"""Approval broker core and its two HTTP listeners.

Client API  (CLI, `X-Client-Key`):  create a request, long-poll for the result.
Approval UI (behind Authentik):      the page the push notification opens.

The approval nonce exists only in the push URL. It is never returned to the
client, which gets an opaque request id to poll with.

Per-secret policy (`approval` in config):
  prompt  every use needs an approval (default)
  allow   released without a prompt, but only for modes in `auto_modes`
          (default `risk.auto_modes`, ["http", "env"]; an SSH key defaults to
          ["ssh_sign"]). An env request whose script text is not visible always prompts.
Everything, including auto-approved use and rejected attempts, is audited.
"""
import base64
import binascii
import collections
import copy
import dataclasses
import hashlib
import hmac
import html
import functools
import ipaddress
import json
import logging
import os
import queue
import random
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .audit import AuditLog
from .backends import BackendError
from .backends.base import BackendConflict, BackendInvalid, BackendNotFound
from .backends import base as backend_base
from . import audit_api
from . import localtime as localtime_mod
from . import clientver
from . import destguard
from . import downloads as downloads_mod
from . import tlspin as tlspin_mod
from . import errclass
from . import httpcheck
from . import masking
from . import notify as notify_mod
from . import oauth2refresh as oauth2_mod
from . import oauth2login as oauth2login_mod
from . import admin_api
from . import adminsnap as adminsnap_mod
from . import approver_api as approver_mod
from . import approver_history as approver_history_mod
from . import presence as presence_mod
from .notify import NotifyError  # noqa: F401 -- re-exported
from . import grants as grants_mod
from . import approvalopts as aopts_mod
from . import icon as icon_mod
from . import standing as standing_mod
from . import guidance as guidance_mod
from . import guidancesuggest as guidancesuggest_mod
from . import proposals as proposals_mod
from . import rulesprop as rulesprop_mod
from . import credreq as credreq_mod
from . import sudomode as sudo_mod
from . import execmode as exec_mod
from . import execprobe as execprobe_mod
from . import execprecheck as execprecheck_mod
from . import execrun as execrun_mod
from . import riskmodel as riskmodel_mod
from . import autorules as autorules_mod
from . import credlinks as credlinks_mod
from . import credpolicy as credpolicy_mod
from . import uirules as uirules_mod
from . import clients as clients_mod
from . import clientspage as clientspage_mod
from . import emailsafe as emailsafe_mod
from . import clock as clock_mod
from . import plans as plans_mod
from . import planflow
from . import placeholders as placeholders_mod
from . import sessions as sessions_mod
from . import wssessions as ws_mod
from . import sshhosts as sshhosts_mod
from . import serverdir as serverdir_mod
from . import machines as machines_mod
from . import prompt as prompt_mod
from . import quickprompt as quick_mod
from . import crededitor as crededitor_mod
from . import valueremoval as valueremoval_mod
from . import aliases as aliases_mod
from . import sshrules as sshrules_mod
from . import risk as risk_mod
from . import request_details as details_mod
from . import scripts as scripts_mod
from . import sshkey
from . import structured
from . import peek as peek_mod
from . import keyprovider as keyprovider_mod
from . import yolo as yolo_mod
from .history import History, OUTCOMES

MAX_PENDING = 3
DENY_COOLDOWN = 60
HIST_RECENT, HIST_PAGE, HIST_MAX = 8, 25, 500   # history rows: collapsed, per page, ceiling
MAX_RESPONSE_BYTES = 1_000_000
MAX_REQUEST_BYTES = 8_000_000
MAX_STORE_VALUE = 65_536
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
# an allowed_hosts entry: a host name, optionally with :port (a port is how an IP literal is allowed
# off the default ports; see destguard.ip_port_ok)
_HOST_ENTRY_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$")
_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,60}$")
# Variable names that change how a process loads code or resolves commands: a
# secret exposed under one of these in env mode would be a code-execution primitive.
_DANGEROUS_VAR_RE = re.compile(
    r"^(LD_.*|DYLD_.*|PYTHON.*|NODE_.*|GIT_.*|PERL.*|RUBY.*|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|"
    r"PATH|BASH_ENV|ENV|IFS|PS4|PROMPT_COMMAND|SHELL|HOME|CDPATH|GCONV_PATH|HOSTALIASES|"
    r"LOCPATH|NLSPATH|MALLOC_.*|TMPDIR|SSH_ASKPASS|EDITOR|VISUAL|PAGER|"
    r"CLASSPATH|JDK_JAVA_OPTIONS|OPENSSL_.*|SSL_CERT_.*|REQUESTS_CA_BUNDLE|CURL_.*|DOCKER_.*|"
    r"KUBECONFIG|.*_PROXY|SHELLOPTS|BASHOPTS|ZDOTDIR|SUDO_ASKPASS|BROWSER|LESS.*|SECRET_BROKER_.*)$")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_ .-]{0,59}$")
_ITEM_RE = re.compile(r"^[^\x00-\x1f]{1,100}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")   # a vault id, not a name
APPROVAL_VALUES = ("prompt", "allow")


class Channel:
    """How a decision may arrive. Every decision goes through Broker.decide_via;
    the channel only says what that entry must enforce for it. The caller of
    decide_via is responsible for the channel's own authentication (SSO header,
    CSRF / same-origin guards, ...)."""

    def __init__(self, token_required, may_create_always, may_create_grant=False,
                 may_create_ssh_rule=False):
        self.token_required = token_required        # must present the request's action token
        self.may_create_always = may_create_always  # may create an always-allow rule
        self.may_create_grant = may_create_grant    # may create a time-boxed grant
        self.may_create_ssh_rule = may_create_ssh_rule  # may create a standing per-host SSH rule


# Registry of decision channels; the key is the `channel` audit field.
CHANNELS = {
    "dashboard": Channel(token_required=False, may_create_always=True,
                         may_create_grant=True, may_create_ssh_rule=True),  # POST /decide
    "link": Channel(token_required=False, may_create_always=True,
                    may_create_grant=True, may_create_ssh_rule=True),      # POST /a/<nonce>
    "push": Channel(token_required=True, may_create_always=False),        # POST /push/decide
    "ha": Channel(token_required=True, may_create_always=False),          # POST /v1/hooks/ha/decide
    "telegram": Channel(token_required=True, may_create_always=False),    # Telegram callback button
    # the macOS approver app (POST /v1/approver/decide): the OIDC bearer check is its authentication
    "app": Channel(token_required=False, may_create_always=True, may_create_grant=True),
    # YOLO mode (yolo.py): the broker approves on the human's behalf while it is on. Creates nothing standing.
    "yolo": Channel(token_required=False, may_create_always=False),
}


_ORIGIN_RE = re.compile(r"(https?)://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,5}))?")
MAX_EXTRA_ORIGINS = 4


def parse_extra_origins(raw, field="approve_extra_origins"):
    """Validate `approve_extra_origins` -> a tuple of normalised (scheme, host[:port]) pairs.
    Each entry is exactly `https://host[:port]` or `http://host[:port]`: no path, no
    wildcard, no userinfo. None means no extras. Raises ValueError naming the field."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError(f"{field} must be a list of origins")
    if len(raw) > MAX_EXTRA_ORIGINS:
        raise ValueError(f"{field} may list at most {MAX_EXTRA_ORIGINS} origins")
    out = []
    for i, v in enumerate(raw):
        m = _ORIGIN_RE.fullmatch(v) if isinstance(v, str) and v.isascii() else None
        if m is None or ".." in m.group(2) or (m.group(3) and not 1 <= int(m.group(3)) <= 65535):
            shown = v[:80] if isinstance(v, str) and v.isprintable() and v.isascii() else "(not a plain origin string)"
            raise ValueError(f"{field}[{i}] must be exactly https://host[:port] or http://host[:port], "
                             f"with no path or wildcard (got {shown!r})")
        out.append((m.group(1), m.group(2).lower() + (":" + str(int(m.group(3))) if m.group(3) else "")))
    return tuple(dict.fromkeys(out))


def origin_allowed(origin, base_url, extras):
    """True when an Origin header names the approval site: the primary (`approve_base_url`,
    compared by netloc as before) or an exact scheme+host+port match of a listed extra.
    No suffix, prefix or wildcard matching."""
    want = urllib.parse.urlsplit(base_url or "").netloc
    if want and urllib.parse.urlsplit(origin).netloc == want:
        return True
    m = _ORIGIN_RE.fullmatch(origin) if origin.isascii() else None
    if m is None:
        return False
    try:
        allowed = parse_extra_origins(extras)
    except ValueError:
        return False        # a bad list never widens the check
    key = (m.group(1), m.group(2).lower() + (":" + str(int(m.group(3))) if m.group(3) else ""))
    return key in allowed


class SshRefused(PermissionError):
    """A sign request refused on server identity; audited as ssh_sign_refused,
    not as a plain rejection (its reason class is policy context)."""

    def __init__(self, message, reason, **fields):
        super().__init__(message)
        self.reason, self.fields = reason, fields


SSH_AGENT_VALUES = ("allow", "ask", "off")      # key metadata `ssh_agent`: what `asb ssh-agent` signing may do
_CLAIM_RE = re.compile(r"[A-Za-z0-9@._:\[\]%,()+ -]{1,200}")


class Request:
    auto = False        # True once policy approved it and its release runs on its own thread (_release_by_policy)
    # True while the broker is still deciding whether a human is needed (host check, risk rating, rules,
    # policy, grants): the request is pending but has no card yet, so one that a rule or policy releases
    # never flashes up on the requests page. Cleared when it is handed to the human (_push).
    routing = False

    def __init__(self, mode, names, spec, source, ttl, peer=None, client=None):
        self.id = secrets.token_urlsafe(16)
        # who authenticated this request: {"id", "name"}. Verified (it comes from the
        # credential presented), unlike `source`, which is the client's own user@host claim.
        if not client:
            raise ValueError("a request needs the client that authenticated it")
        self.client = client
        self.nonce = secrets.token_urlsafe(24)
        self.mode = mode          # "env" | "http" | "store" | "ssh_sign" | "guidance" | "rules" | "credential" | "plan" | "session" | "sudo" | "exec" | "ws_message"
        self.plan_id = None       # mode "plan": the plan this card would start
        self.names = names
        self.aliases_used = {}    # {alias: canonical} when the agent asked by a former name
        # sudo: the agent's own client, named by a single-use ticket it got before running the root helper
        # ({"id", "name"} or None). Its only effect: that client also sees this request's audit events.
        self.watcher = None
        self.spec = spec
        self.source = source      # client-claimed
        self.peer = peer          # the client's address: the socket peer, or the X-Forwarded-For hop when
                                  # the socket peer is a configured trusted proxy (see `proxy_peer`)
        self.proxy_peer = None    # that trusted proxy's socket address when `peer` came from X-Forwarded-For
        self.created = clock_mod.now()
        self.expires = self.created + ttl
        self.status = "pending"   # pending|approved|denied|expired|failed|released
        self.error = None
        self.result = None
        self.summary = None       # advisory, unverified
        self.summary_model = None  # model that wrote the summary (None: unknown)
        self.summary_source = None  # "model", "deterministic" or None
        self.summary_reason = None  # why a deterministic line was used (a class), human views only
        self.summary_rule = None    # the check that rejected the reply (a fixed word), human views only
        self.summary_pending = False  # the model description is still being written (display only)
        self.late_rating = None     # a rating that arrived after the verdict was fixed: display only
        self.late_seq = 0           # bumps when a late description or rating arrives (card refresh)
        self.risk = None          # {"level","model","reasons"}
        self.always = None        # outcome of an "always allow" click, if any
        self.always_grant = None  # the covers words of an Always grant this request's approval made, if one
        self.session_rule_name = None  # the session rule an Always on a session card stored or found
        self.ssh_rule = None      # outcome of an "Always: this host" click: created|exists|refused|...
        self.approver = None
        self.action_hash = None   # sha256 of the push-button token; None once spent
        self.notify_grant = None  # (kind, minutes) of the notification's "Allow N min" button, when it has one
        self.notification = None  # the Notification sent for this request
        self._notify_state = "none"   # none|queued|sending|done: the send job (see _notify_job)
        self._resolve_after = None    # status to announce when the in-flight send finishes
        self._held_sending = False    # True while _release_held is sending held leaves
        self._held_resolve_after = None  # status to announce to held leaves once _release_held finishes
        self._held_leaves = None      # leaves currently being sent (or just resolved) by _release_held
        self._held_resolved_status = None  # status already resolved on _held_leaves by _release_held
        self._sent_to = None      # leaf transports that sent it; None = all (presence hold)
        self.offered = frozenset()  # action ids offered on any token-carrying transport
        self.apply = None         # guidance proposal: the entry indexes the approver ticked
        # guidance (also inside a policy proposal) approved in the approver app: each entry is written only over
        # the current text its review showed (the page instead shows a stale entry and lets the human tick it)
        self.guidance_base_check = False
        self.exec_settled = threading.Event()   # exec: set when the background host check has been fully acted on
        self.exec_choice = None   # unpinned exec: what the human chose ("once", "remember", "replace"); None until decided
        self.exec_channel = None  # unpinned exec: the channel that decision came through (audit)
        self.call_spec = None     # session call: the full call (bodies included) until it has been sent; then None
        self.sess_state = None    # session call: {"sent": bool}, whether the request left the broker
        self.session = None       # http session this call runs in (sessions.py); None for a normal request
        self.download_sid = None  # session download: the agent's session id, for the ticket (downloads.Tickets.issue)
        self.gclasses = {}        # guidance proposal: failed entry name -> error class (approver only)
        self.done = threading.Event()


class _InternalRefused(ValueError):
    """An internal refusal already audited (hidden event); the text is the generic one."""


class Broker(sshrules_mod.SshRulesMixin, uirules_mod.UiRulesMixin, clients_mod.ClientsMixin, sessions_mod.SessionsMixin,
             ws_mod.WsMixin, planflow.PlansMixin, yolo_mod.YoloMixin, adminsnap_mod.AdminMixin):
    def __init__(self, config, backend, notifier, audit=None, summarizer=None,
                 background_load=False, push=None, dest_guard=None):
        self.push = push                # PushStore when the webpush transport is configured
        self._init_yolo()               # YOLO mode: off at every start, never persisted (see yolo.py)
        self.cfg = config
        self.cfg["secrets"] = {}        # the catalog lives in the vault; see refresh_catalog()
        self.cfg["aliases"] = {}        # {former name: credential name}; see aliases.py and resolve_names()
        self._catalog_at = 0.0
        self._catalog_sig = None
        self._started_at = time.time()
        self._catalog_stats = {"count": 0, "invalid": 0, "adopted": 0, "loaded_at": None}
        self._backend_ok = True         # False while the last vault read failed
        self._refreshing = threading.Lock()
        self._cfg_lock = threading.Lock()
        self._cred_busy_lock = threading.Lock()   # leaf lock: serializes rename/delete against new bindings
        self._cred_busy = set()                   # credential names currently being renamed or deleted
        self.watchdog = None            # set by __main__: hang detection for /healthz (see watchdog.py)
        self._cfg_gen = 0               # bumped by every write of a credential's rules; see refresh_catalog
        self.summarizer = summarizer
        self._kp_seen = set()           # summary key credentials seen in the catalog (see _summary_key_read)
        self._desc_lock = threading.Lock()
        self._desc_counts, self._desc_reasons, self._desc_rules = {}, {}, {}
        self.backend = backend
        self.notifier = notifier            # property: adapts legacy transports
        self.action_policy = notify_mod.parse_action_policy(
            config.get("notify_actions"), "notify_actions")
        self._audit = audit if isinstance(audit, AuditLog) else AuditLog(audit)
        # ONE destination guard for every outbound call made for an agent (http, sessions, plans).
        # `dest_guard` is the Python-API injection point (tests); the JSON config only adds deny CIDRs.
        self.dest_guard = dest_guard or destguard.DestGuard.from_config(config)
        self.oauth2 = oauth2_mod.Refresher()     # keeps oauth2 credentials' access tokens fresh
        self.oauth2_flows = oauth2login_mod.Flows()  # web sign-ins in progress (PKCE verifier, entered secret)
        # an explicit null means "default"; the REAL bound ports are registered again in serve()
        self.dest_guard.register_ports(config.get("client_port") or 8800, config.get("approval_port") or 8801)
        self._trusted_proxies = parse_trusted_proxies(config)      # client API listener only
        self._approval_proxies = parse_trusted_proxies(config, "approval_trusted_proxies")   # approval listener only
        self._peer_refused = {}
        self._peer_obs = 0
        (self._proxy_secret, self._proxy_secret_header,
         self._secret_errors) = self._load_proxy_secret(config)
        # asked for by the CONFIG KEY, not by whether it loaded: a broken secret never opens the listener
        self._secret_required = config.get("approval_proxy_secret_file") is not None
        if self._proxy_secret:      # never reaches an agent: stripped from outbound headers, masked in responses
            self.dest_guard.strip_headers = (self._proxy_secret_header,)
            self.dest_guard.mask_values = (self._proxy_secret,)
        self.ha_hook = notify_mod.parse_ha_hook(
            config.get("ha_hook"), lambda p: open(p).read().strip())
        self._ha_rate = {}              # source ip -> {"t", "n", "drop"}; <= RATE_MAP_CAP
        self._ha_unauth = {"t": 0.0, "n": 0, "drop": 0}   # shared bad-key bucket
        self._ha_rate_lock = threading.Lock()
        self._app_rate = {}             # approver API, valid tokens: source ip -> {"t", "n", "drop"}
        self._app_unauth = {"t": 0.0, "n": 0, "drop": 0}  # approver API: shared bucket for refused tokens
        self._tg_refusals = {"t": None, "n": 0, "drop": 0}   # coalescing window for telegram_decide_refused
        self._tg_lock = threading.Lock()
        # the macOS approver app (approver_api.py): None, or {cfg, verifier, feed} plus an `app` notify leaf
        self.approver = approver_mod.setup(config.get("approver_api"), config.get("allowed_user"), self.log)
        if self.push is not None:       # send failures, removed subscriptions and the receipt watchdog are audited
            self.push.log = self.log
        self.notifier = self._notifier              # adds the app leaf when configured
        if self.ha_hook is not None and not self.ha_hook["allowed_devices"]:
            self.log("ha_hook_any_device", warning="ha_hook.allowed_devices is empty: "
                     "any device id is accepted (it is recorded, not verified)")
        self.history = History(self._audit._path)
        self.details_cfg = details_mod.parse_config(config.get("request_details"))
        self.details = None             # retained headers/bodies for history; see request_details.py
        if self.details_cfg["enabled"] and self._audit._path:
            self.details = details_mod.DetailsStore(
                os.path.join(os.path.dirname(os.path.abspath(self._audit._path)), "request_details.db"),
                self.details_cfg, self.log)
            self.details.start()
        self.presence_cfg = presence_mod.parse_config(config.get("notify_presence"))
        self.display_tz = localtime_mod.parse_config(config.get("display_timezone"))   # push text has no browser
        self.presence_clock = time.time         # injectable (tests)
        self.presence = presence_mod.Presence(self.presence_cfg["ttl_s"],
                                              clock=lambda: self.presence_clock())
        self.presence_tick_s = 1.0              # the ack wait (ack_s) ends within a second of its deadline
        self._presence_autostart = True         # tests drive presence_tick() themselves
        self._held = {}                         # rid -> held notification; in memory only
        self._acks = collections.OrderedDict()  # rid -> {tab: (alert, device)}: display acks; <= MAX_ACKED
        self._held_lock = threading.Lock()
        self._presence_thread = None
        self._nq = queue.Queue()                # notification sends, run off the request thread
        self._nq_cv = threading.Condition()
        self._nq_pending = 0
        self._nq_threads = 0
        self._presence_rate = {}                # user -> {"t","n"}; <= RATE_MAP_CAP
        self._csrf_key = secrets.token_bytes(32)    # per process: tokens die with a restart
        self._dest_warned = set()
        self._lock = threading.Lock()
        self._by_id = {}
        self._by_nonce = {}
        self._denied_at = {}
        self._rules_denied_at = {}      # client id -> when its last rule proposal was denied
        if backend_base.CAP_ON_EVENT in backend.capabilities:
            backend.on_event = self.log
        self._auto_max, warn = risk_mod.parse_auto_approve_max(config.get("risk"), "risk")
        if warn:
            self.log("config_warning", warning=warn)
        self._default_auto_modes = risk_mod.parse_auto_modes(config.get("risk"), "risk")
        self.proposals_cfg = proposals_mod.parse_config(config.get("guidance_proposals"))
        self.credreq_cfg = credreq_mod.parse_config(config.get("credential_requests"))
        self.sudo_cfg = sudo_mod.parse_config(config.get("sudo"))
        self._sudo_tickets = {}                 # ticket -> {"client": {"id", "name"}, "expires"}; under _lock
        self.exec_cfg = exec_mod.parse_config(config.get("exec"))        # (a property: sizes the run slots)
        self.downloads_cfg = downloads_mod.parse_config(config.get("downloads"))
        self.downloads = downloads_mod.Tickets(self.downloads_cfg["ticket_ttl_s"],    # its own lock
                                               on_abandon=self._download_abandoned)
        self._exec_prober = execprobe_mod.Prober(self.dest_guard, lambda: self.exec_cfg)
        self.exec_probe = self._exec_prober.probe       # (host, port, client_id) -> keys or {"label"}; tests replace it
        self.exec_precheck = self._exec_precheck        # (req, fingerprint, address) -> (result, detail, cached)
        self._precheck_cache = {}                       # (host fp, port, account, key fp) -> (result, until)
        # each uncached pre-check is one failed publickey attempt in the server's log (MaxAuthTries, fail2ban): at
        # most PRECHECK_PER_SERVER per server per 10 minutes, whatever the account, so an agent cannot cycle account
        # names to probe the server or get the broker banned; past it the human is asked as before
        self._precheck_limiter = execprobe_mod.RateLimiter(self.PRECHECK_PER_SERVER, self.PRECHECK_OVERALL,
                                                           window_s=600.0)
        self._unreachable_times = {}                    # client id -> recent exec_unreachable times (burst audit)
        self.probe_bursts = {}                          # client id -> (time, count) of its last exec_probe_burst (Clients tab)
        if self.exec_cfg["enabled"] and self._exec_state_dir():
            execrun_mod.sweep(self._exec_state_dir())       # a crashed run may have left an agent and a directory
        self.auto_rules = autorules_mod.parse(config.get("auto_approve"))
        # guidance applies: vault writes are serialized and spaced; transient errors are retried.
        # The clock, sleep and jitter are attributes so tests can drive them.
        self._gwrite_lock = threading.Lock()
        self._gwrite_last = None            # monotonic time the last proposal write finished
        self._sleep, self._mono, self._jitter = time.sleep, time.monotonic, random.uniform
        self._gretry_lock = threading.Lock()
        self._gretry = {}                   # proposal id -> text of FAILED entries, in memory only
        for kp in getattr(summarizer, "key_providers", ()):
            kp.attach(self._summary_key_read, self.log)     # internal vault read; see below
        self._init_clients(config)
        self._init_admin()
        self._init_sessions(config)
        self._init_ws(config)
        self._init_grants(config)
        self._init_servers()
        self._init_plans(config)
        self._init_ssh_rules()
        apath = self._audit._path
        self.auto_rule_usage = sshrules_mod.Usage(
            os.path.join(os.path.dirname(os.path.abspath(apath)), "auto_rules_state.json") if apath else None,
            self.log, prefix="auto_rules")
        self._init_ui_rules()
        rpath = os.path.join(os.path.dirname(os.path.abspath(apath)), "exec_readonly.json") if apath else None
        try:
            self.readonly_store = rulesprop_mod.ReadonlyStore(rpath)
        except (OSError, ValueError) as e:       # fail safe: no stored entry rates anything low
            aside = None
            try:                                 # keep the bad file as evidence; the next apply starts a new one
                aside = f"{rpath}.corrupt-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
                os.replace(rpath, aside)
            except OSError:
                aside = None
            self.log("exec_readonly_load_failed", error=type(e).__name__, moved_to=os.path.basename(aside or "") or None)
            self.readonly_store = rulesprop_mod.ReadonlyStore(None)
            self.readonly_store.path = rpath
            self.readonly_store.load_problem = os.path.basename(aside) if aside else "unreadable"
        if not self.dest_guard.allow_loopback:
            for w in self.trust_warnings():
                self.log("config_warning", warning=w)
            for e in self.trust_errors():
                self.log("config_error", error=e)
                logging.getLogger("secret_broker").error("%s", e)
            for i in self.startup_info():
                self.log("config_info", info=i)
                logging.getLogger("secret_broker").info("%s", i)
        elif self._secret_errors:
            for e in self._secret_errors:
                self.log("config_error", error=e)
        if background_load:
            # Listen right away; the first requests wait on the same lock.
            self._refreshing.acquire()
            threading.Thread(target=self._initial_load, daemon=True).start()
        else:
            self._initial_load(locked=False)

    @staticmethod
    def _new_request(*a, **k):
        return Request(*a, **k)

    @property
    def notifier(self):
        return self._notifier

    @notifier.setter
    def notifier(self, value):
        value = notify_mod.adapt(value)             # signature detection happens once, here
        ap = getattr(self, "approver", None)
        self._notifier = value if ap is None else approver_mod.with_app_leaf(value, ap.notifier, ap.on_undelivered)
        for leaf in notify_mod.leaves(self._notifier):
            if notify_mod.transport_type(leaf) == "apns" and hasattr(leaf, "attach"):
                leaf.attach(self)       # audits through the broker, picks each prompt's buttons from the request

    @property
    def apns(self):
        """The `apns` notify transport (apns.ApnsNotifier), or None when it is not configured."""
        return next((leaf for leaf in notify_mod.leaves(self._notifier)
                     if notify_mod.transport_type(leaf) == "apns"), None)

    def _initial_load(self, locked=True):
        try:
            try:
                self.refresh_catalog()
            except Exception as e:  # noqa: BLE001 -- start anyway; requests retry the load
                self._backend_ok = False
                self.log("catalog_error", error=str(e)[:200])
            try:
                self.servers.load(seed=self._known_hosts_seed if self._backend_ok else None)
            except Exception as e:  # noqa: BLE001 -- labels only: never stop the broker
                self.log("servers_file_corrupt", warning="server names were not loaded", error=str(e)[:120])
            try:
                self.machines.load()
            except Exception as e:  # noqa: BLE001 -- labels only: never stop the broker
                self.log("machines_file_corrupt", warning="machine names were not loaded", error=str(e)[:120])
            # before the first request is served (they wait on _refreshing). If the catalog failed to load, an
            # old-format exec grant cannot be converted and is dropped: it asks again, never widens. Loaded with
            # timed grants off too (they stay unused, and can be revoked), so a root grant whose client lost the
            # right while the broker was down ends now instead of coming back later.
            self.grants.load()
            self._end_root_grants()
            if not self.grants_cfg["enabled"]:
                self.grants.forget()        # off: the other grants stay in the file, unused, as before
            try:
                if self._backend_ok:
                    self._check_summary_key_catalog()
                for kp in getattr(self.summarizer, "key_providers", ()):
                    kp.get()                    # warm the key (a background read) so the first request has it
            except Exception:  # noqa: BLE001
                pass
            self.log("startup", policies={
                n: {"approval": sc.get("approval", "prompt"), "auto_modes": self._auto_modes(sc)}
                for n, sc in sorted(self.cfg["secrets"].items())})
        finally:
            if locked:
                self._refreshing.release()

    # -- catalog (the vault is the source of truth) ---------------------------
    CATALOG_TTL = 60            # a request refreshes if the catalog is older than this
    CATALOG_BG_TTL = 60         # discovery serves the cache and refreshes in the background
    FORCED_SYNC_MIN_AGE = 10    # a request that misses a name re-syncs a remote vault, at most this often

    @staticmethod
    def _entry(item, meta):
        """Validated in-memory secret entry from an item's broker metadata."""
        name = meta.get("name") or re.sub(r"[^a-z0-9_-]+", "-", item.lower()).strip("-")[:41]
        if not _NAME_RE.match(name or ""):
            raise ValueError(f"cannot derive a secret name from {item!r}")
        approval = meta.get("approval", "prompt")
        if approval not in APPROVAL_VALUES:
            raise ValueError(f"approval must be one of {APPROVAL_VALUES}")
        # No hosts = not an HTTP credential (a Wi-Fi password, say): it can never
        # be used in http mode, only fetched with approval in env mode.
        hosts = meta.get("allowed_hosts") or []
        if (not isinstance(hosts, list) or len(hosts) > 10
                or not all(isinstance(h, str) and _HOST_ENTRY_RE.match(h)
                           and destguard.split_entry(h)[0] is not None for h in hosts)):
            raise ValueError("allowed_hosts must be up to 10 plain hostnames")
        fp = meta.get("tls_fingerprint")
        if fp is not None:
            fp = tuple(tlspin_mod.pin_list(fp))
        verify = meta.get("tls_verify", True)
        if not isinstance(verify, bool):
            raise ValueError("tls_verify must be true or false")
        if not verify and fp is None:
            public = [h for h in hosts if not _private_host(h)]
            if public or not hosts:
                raise ValueError("tls_verify=false is only allowed for private hosts "
                                 f"(not {', '.join(public) or 'a secret without hosts'}); pin a fingerprint instead")
        raw_vars = meta.get("vars")
        if not isinstance(raw_vars, dict) or not raw_vars:
            raise ValueError("vars must be a non-empty object")
        ssh = meta.get("ssh", False)
        if not isinstance(ssh, bool):
            raise ValueError("ssh must be true or false")
        if "plans" in meta and not isinstance(meta["plans"], bool):
            raise ValueError("plans must be true or false")
        if "ssh_agent" in meta:
            if not ssh:
                raise ValueError("ssh_agent only applies to an ssh key secret")
            if meta["ssh_agent"] not in SSH_AGENT_VALUES:
                raise ValueError("ssh_agent must be one of allow, ask, off")
        if ssh:
            if len(raw_vars) != 1:
                raise ValueError("an ssh key secret has exactly one variable (the private key)")
            try:
                sshkey.blob_from_line(str(meta.get("ssh_public_key") or ""))
            except sshkey.SshKeyError:
                raise ValueError("an ssh key secret needs ssh_public_key (ssh-ed25519 AAAA...)") from None
            ref0 = next(iter(raw_vars.values()))
            if (ref0 if isinstance(ref0, dict) else {}).get("field", "auto") not in ("private_key", "auto"):
                raise ValueError("an ssh key secret's variable must use the private_key field")
        auto_rules = None
        if meta.get("auto_rules") is not None:      # an ssh key holds only `exec` rules, any other credential none of them
            auto_rules = autorules_mod.parse_stored(meta["auto_rules"], name, ssh=ssh)
        ssh_hosts = None
        if meta.get("ssh_hosts") is not None:
            if not ssh:
                raise ValueError("ssh_hosts only applies to an ssh key secret")
            ssh_hosts = Broker._ssh_hosts(meta["ssh_hosts"])
        ssh_rules = None
        if meta.get("ssh_rules") is not None:
            if not ssh:
                raise ValueError("ssh_rules only applies to an ssh key secret")
            ssh_rules = sshrules_mod.parse(meta["ssh_rules"])
        vars_ = {}
        for var, ref in raw_vars.items():
            ref = ref if isinstance(ref, dict) else {}
            if not _VAR_RE.match(var):
                raise ValueError(f"bad variable name {var!r}")
            if _DANGEROUS_VAR_RE.match(var):
                raise ValueError(f"variable name {var!r} is reserved (it changes how processes run)")
            if ref.get("item") not in (None, "", item):
                raise ValueError(f"{var}: a secret can only use its own item's fields")
            field = ref.get("field") or "auto"
            if field in backend_base.RESERVED_FIELDS:
                raise ValueError(f"{var}: field {field!r} is reserved")
            vars_[var] = {"item": item, "field": field}
            if "secret" in ref:
                if not isinstance(ref["secret"], bool):
                    raise ValueError(f"{var}: secret must be true or false")
                if ref["secret"] is False:
                    vars_[var]["secret"] = False
            if ref.get("key"):
                vars_[var]["key"] = str(ref["key"])
        aliases = aliases_mod.parse(meta.get("aliases"), name, _NAME_RE, Broker.RESERVED_NAMES)
        standing = None
        if meta.get("standing") is not None:
            standing = standing_mod.parse(meta["standing"], name)
        try:
            note, ginvalid = guidance_mod.from_meta(meta), None   # policy context, never shown to agents
        except guidance_mod.HiddenCharsError as e:
            note, ginvalid = None, str(e)       # ignored for classification; the credential stays valid
        ws_cfg = None
        if meta.get("ws") is not None:
            if ssh or not hosts:
                raise ValueError("ws only applies to an http credential with allowed_hosts")
            ws_cfg = ws_mod.parse_cred_config(meta["ws"], vars_)
        oauth2_cfg = None
        if meta.get("oauth2") is not None:
            if ssh or not hosts:
                raise ValueError("oauth2 only applies to an http credential with allowed_hosts")
            oauth2_cfg = oauth2_mod.parse_cred_config(meta["oauth2"], vars_, [h.lower() for h in hosts])
        entry = {**meta, "vars": vars_, "allowed_hosts": [h.lower() for h in hosts],
                 "_human": "created" not in meta,     # not made by a store / credential request
                 "approval": approval, "_item": item, "_meta": meta,
                 "_tls": {"fingerprint": fp, "verify": verify}}
        entry.pop("guidance", None)
        entry.pop("ws", None)
        entry.pop("aliases", None)
        if aliases:
            entry["aliases"] = aliases      # parsed; an input to resolve_names only, never in discovery/status output
        entry["_ws"] = ws_cfg           # operator config (handshake template, origin); never agent input, never listed
        entry.pop("oauth2", None)
        if oauth2_cfg:
            entry["_oauth2"] = oauth2_cfg   # operator config (token endpoint, which variable is which); never listed
        if ginvalid:
            entry["guidance_invalid"] = ginvalid
        entry.pop("ssh_hosts", None)
        entry.pop("ssh_rules", None)
        entry.pop("auto_rules", None)
        entry.pop("standing", None)
        if standing:
            entry["standing"] = standing        # parsed; policy context, never in discovery/status output
        if ssh_rules:
            entry["ssh_rules"] = ssh_rules      # parsed; policy context, never in discovery/status output
        if auto_rules:
            entry["auto_rules"] = auto_rules    # parsed; policy context, never in discovery/status output
        if ssh_hosts and (ssh_hosts["known"] or ssh_hosts["allowed"] or ssh_hosts["allow_forwarded"]):
            entry["ssh_hosts"] = ssh_hosts      # parsed; never part of discovery/status output
        if note:
            entry["guidance"] = note
        return name, entry

    @staticmethod
    def _ssh_hosts(raw):
        """Validate a key's `ssh_hosts` metadata -> {"known": {fp: [names]}, "allowed": [..]|None}."""
        if not isinstance(raw, dict):
            raise ValueError("ssh_hosts must be an object")
        extra = sorted(set(raw) - {"known_hosts", "allowed_hosts", "allow_forwarded"})
        if extra:
            raise ValueError(f"ssh_hosts has unknown field {extra[0]!r} "
                             "(known_hosts, allowed_hosts, allow_forwarded)")
        fwd = raw.get("allow_forwarded", False)
        if not isinstance(fwd, bool):
            raise ValueError("ssh_hosts.allow_forwarded must be true or false")

        def strings(field, max_n, max_len):
            v = raw.get(field)
            if v is None:
                return None
            if (not isinstance(v, list) or len(v) > max_n
                    or not all(isinstance(x, str) and 0 < len(x.strip()) <= max_len for x in v)):
                raise ValueError(f"ssh_hosts.{field} must be a list of up to {max_n} strings "
                                 f"(each up to {max_len} characters)")
            return [x.strip() for x in v]
        known = sshkey.parse_known_hosts(strings("known_hosts", 200, 2048) or [])
        allowed = strings("allowed_hosts", 50, 255)
        if allowed is not None:
            if not allowed:
                raise ValueError("ssh_hosts.allowed_hosts needs at least one entry "
                                 "(leave it out to accept any server)")
            if any(re.search(r"\s", a) for a in allowed):
                raise ValueError("ssh_hosts.allowed_hosts entries are a host name or a SHA256: fingerprint")
            allowed = [a.rstrip("=") if a.startswith("SHA256:") else a.lower() for a in allowed]
        return {"known": known, "allowed": allowed, "allow_forwarded": fwd}

    @staticmethod
    def _auto_meta(item, info):
        """Defaults for an item that has no broker metadata (copied or created in
        a vault client): hosts from its login URLs, one variable per usable field,
        approval on every use. None if there is nothing to expose."""
        base = re.sub(r"[^A-Z0-9]+", "_", item.upper()).strip("_")[:30]
        if not base or not base[0].isalpha():
            base = "ITEM_" + base
        vars_ = {}
        if info.get("username"):
            vars_[f"{base}_USERNAME"] = {"field": "username"}
        if info.get("password"):
            vars_[f"{base}_PASSWORD"] = {"field": "password"}
        if info.get("notes") and not info.get("login"):
            vars_[f"{base}_NOTE"] = {"field": "notes"}
        for f in info.get("fields") or []:
            v = f"{base}_" + re.sub(r"[^A-Z0-9]+", "_", f.upper()).strip("_")
            if _VAR_RE.match(v):
                vars_[v] = {"field": f}
        hosts = []
        for uri in info.get("uris") or []:
            host = urllib.parse.urlsplit(uri if "//" in uri else "//" + uri).hostname
            if host and _HOST_RE.match(host) and host.lower() not in hosts:
                hosts.append(host.lower())
        if info.get("ssh_public_key"):
            # an SSH key item (kind ssh_key): only ever usable to sign, never released
            return {"allowed_hosts": [], "vars": {f"{base}_SSH_KEY": {"field": "private_key"}},
                    "approval": "prompt", "ssh": True, "ssh_public_key": info["ssh_public_key"]}
        if not vars_:
            return None
        return {"allowed_hosts": hosts[:10], "vars": vars_, "approval": "prompt"}

    def _guard_entry_hosts(self, name, entry):
        """A catalog entry that came from the vault or config (human-edited): an allowed host that
        is loopback, link-local, one of this host's own addresses or a metadata name keeps the
        credential but loses that host, and the operator is told (once per host)."""
        keep = []
        for h in entry.get("allowed_hosts") or []:
            why = self.dest_guard.entry_problem(h, from_store=False)
            if why is None:
                keep.append(h)
            elif (name, h) not in self._dest_warned:
                self._dest_warned.add((name, h))
                self.log("dest_guard_config_error", error="allowed host removed: not an allowed destination",
                         secret=name, host=h[:100])
        entry["allowed_hosts"] = keep

    def linkable_names(self):
        """The credential names a page may link to: everything in the catalog right now."""
        with self._cfg_lock:
            return frozenset(self.cfg["secrets"])

    def refresh_catalog(self, fresh=False, _retries=2):
        """Rebuild the secret catalog from the vault's items. Raises if the vault
        cannot be read, leaving the previous catalog in place. `fresh` first pulls the
        latest from a remote vault (a request named something the catalog lacks, so a
        change made in the vault's own client should be seen now, not at the next sync)."""
        if fresh:
            try:
                self.backend.sync(min_age=self.FORCED_SYNC_MIN_AGE)
            except BackendError as e:
                self.log("vault_sync_failed", error=type(e).__name__)   # the catalog read below reports a real outage
        gen = self._cfg_gen
        rows = self.backend.catalog()
        out, bad, owners, autos = {}, [], {}, []
        for row in rows:
            if row.get("auto") is not None:
                autos.append(row)
                continue
            if isinstance(row["meta"], dict) and row["meta"].get("disabled") is True:
                continue                               # hidden from the broker on purpose
            try:
                if row["meta"] is None:
                    raise ValueError("broker metadata is not a JSON object")
                name, entry = self._entry(row["item"], row["meta"])
                self._guard_entry_hosts(name, entry)
                out[name] = entry
                owners.setdefault(name, []).append(row["item"])
            except ValueError as e:
                bad.append({"item": row["item"], "reason": str(e)[:120]})
        # A name claimed by two items is ambiguous, and "first wins" would let a
        # look-alike item shadow a real secret: drop every claimant (fail closed).
        for name, items in owners.items():
            if len(items) > 1:
                out.pop(name, None)
                bad.extend({"item": i, "reason": f"duplicate secret name {name!r}"} for i in items)
        # Items with no metadata are adopted with defaults, but an explicitly
        # configured secret always wins a name (so a stray copy cannot shadow it),
        # and two adopted items with the same name drop each other.
        adopted, claims = {}, {}
        for row in autos:
            meta = self._auto_meta(row["item"], row["auto"])
            try:
                name, entry = self._entry(row["item"], meta) if meta else (None, None)
                if entry is not None:
                    self._guard_entry_hosts(name, entry)
            except ValueError as e:
                bad.append({"item": row["item"], "reason": str(e)[:120]})
                continue
            if name is None or name in out:
                continue
            entry["auto"] = True
            adopted[name] = entry
            claims.setdefault(name, []).append(row["item"])
        for name, items in claims.items():
            if len(items) > 1:
                adopted.pop(name, None)
                bad.extend({"item": i, "reason": f"duplicate secret name {name!r}"} for i in items)
        out.update(adopted)
        amap, alias_dropped = aliases_mod.build_map(out)
        with self._cfg_lock:
            moved = self._cfg_gen != gen
            if not moved:
                self.cfg["secrets"] = out
                self.cfg["aliases"] = amap
                self._catalog_at = time.time()
                self._backend_ok = True
                self._catalog_stats = {"count": len(out), "invalid": len(bad), "adopted": len(adopted),
                                       "loaded_at": _iso(self._catalog_at)}
        if moved:
            # A rule was added, revoked or expired while the vault was being read: this snapshot may still
            # hold the old rule list (a revoked rule would come back). Read again; if the writes keep
            # overlapping, fail closed: keep the catalog in memory (it has those writes) and try next time.
            if _retries > 0:
                return self.refresh_catalog(False, _retries - 1)
            self.log("catalog_refresh_deferred", reason="rules changed while the vault was being read")
            return
        self.prune_auto_rule_usage()
        self._sync_summary_key(out)
        ginv = {n: e["guidance_invalid"] for n, e in sorted(out.items()) if e.get("guidance_invalid")}
        sig = json.dumps([sorted(out), bad, ginv, alias_dropped], sort_keys=True)
        if sig != self._catalog_sig:
            self._catalog_sig = sig
            for a in alias_dropped:
                self.log("alias_ignored", alias=a, reason="taken")
            self.log("catalog_loaded", count=len(out), names=sorted(out), invalid=bad,
                     adopted=sorted(adopted))
            for n, why in ginv.items():
                self.log("guidance_ignored", secret=n, reason=why)

    def resolve_names(self, names):
        """THE place a requested name becomes a canonical name: (names with every alias replaced by its
        credential, {alias: canonical} for those that were). Run before any check, so a deny list, the
        destination guard, a policy, rule, grant or risk rating only ever sees the canonical name."""
        return aliases_mod.resolve(self.cfg.get("aliases") or {}, names)

    def _alias_taken(self, name):
        """True when `name` is some credential's alias (a name no new credential may take)."""
        return name in (self.cfg.get("aliases") or {})

    def _plan_denied(self, name):
        """True when `plans.deny_secrets` names this credential or any of its aliases."""
        deny = self.plans_cfg.get("deny_secrets") or ()
        return name in deny or any(a in deny for a in (self.cfg["secrets"].get(name) or {}).get("aliases") or ())

    def _internal_secrets(self):
        """(names, vault items lowercased) of the credentials the broker uses for its own
        summary key, plus any catalog entry that points at the same vault item (an alias would
        be a way round the name). Agents can never request, list or change any of them."""
        names = {kp.name for kp in getattr(self.summarizer, "key_providers", ())}
        if not names:
            return frozenset(), frozenset()
        # Atomic reference snapshot: self.cfg["secrets"] is replaced copy-on-write, so reading it
        # needs no _cfg_lock (avoiding lock-order cycles with _sess_lock and PlanStore._lock).
        secrets_ = self.cfg["secrets"]
        items = {str(r.get("item")).lower() for n in names for r in (secrets_.get(n, {}).get("vars") or {}).values()}
        for kp in getattr(self.summarizer, "key_providers", ()):
            # remember where the key lives: while the entry is briefly missing from the catalog the
            # vault item stays protected
            if secrets_.get(kp.name):
                kp.known_items = frozenset(i for i in items)
            items |= set(getattr(kp, "known_items", ()))
        names |= {n for n, sc in secrets_.items()
                  if any(str(r.get("item")).lower() in items for r in (sc.get("vars") or {}).values())}
        return frozenset(names), frozenset(items)

    def _sync_summary_key(self, catalog):
        """The catalog was reloaded: if the key credential's source (item, field, key) changed,
        drop the cached key so the next use re-reads it."""
        for kp in getattr(self.summarizer, "key_providers", ()):
            try:
                ref = ((catalog.get(kp.name) or {}).get("vars") or {}).get(kp.var)
                sig = json.dumps(ref, sort_keys=True, default=str) if ref is not None else None
                if getattr(kp, "_src_sig", sig) != sig:
                    kp.invalidate()
                kp._src_sig = sig
            except Exception:  # noqa: BLE001
                pass

    def internal_snapshot(self):
        """The internal credential names as of NOW. Take it after the catalog was refreshed and use
        that one value for every decision in a request; never reuse an earlier one."""
        return self._internal_secrets()[0]

    def is_internal_secret(self, name):
        return name in self._internal_secrets()[0]

    def _internal_hit(self, names):
        """The first of `names` that is an internal credential (or an alias of its vault item)."""
        internal = self._internal_secrets()[0]
        if not internal:
            return None
        return next((n for n in (names if isinstance(names, (list, tuple)) else ())
                     if isinstance(n, str) and n in internal), None)

    def _items_unknown(self):
        """True when a summary key credential is configured but its vault item was never seen, so a
        store or credential request cannot be checked against it: those fail closed."""
        kps = getattr(self.summarizer, "key_providers", ())
        if not kps:
            return False
        self._internal_secrets()
        return any(not getattr(kp, "known_items", ()) for kp in kps)

    def _log_internal_refusal(self, hit, mode, source, peer, client):
        """The hidden audit event for a refused use of an internal credential: name and reason
        class only. The agent is told the generic unknown-credential wording."""
        self.log("internal_secret_refused", secret=hit, reason="internal_secret", mode=mode,
                 source=source, peer=peer, **self._client_fields(client))

    def _deny_internal(self, mode, names, spec, source, peer, client):
        """Store / credential requests: refuse one whose effective vault item (the explicit `item`,
        else the name) is the summary key's vault item. Names are not checked here: an internal name
        is simply "already exists" / "unknown" like any other credential would be (see the
        validators). With the key's item not yet known the request fails closed."""
        internal, items = self._internal_secrets()
        if not getattr(self.summarizer, "key_providers", ()):
            return
        if self._items_unknown():
            raise ValueError("unknown secret name, but the credential backend is not healthy "
                             "(the catalog may be empty or stale): ask the operator to check "
                             "`asb status` and the store key")
        hit = None
        first = names[0] if names and isinstance(names[0], str) else None
        for cand in (spec.get("item") if isinstance(spec, dict) else None, first):
            if isinstance(cand, str) and cand.lower() in items:
                hit = cand
                break
        if hit is not None:
            self._log_internal_refusal(None, mode, source, peer, client)
            raise _InternalRefused("unknown secret name")

    def _check_summary_key_catalog(self):
        """Startup warning (not an error) when summary.api_key_secret names a credential the
        catalog does not hold yet. It is resolved lazily at first use. No name in the line."""
        for kp in getattr(self.summarizer, "key_providers", ()):
            with self._cfg_lock:
                sc = self.cfg["secrets"].get(kp.name)
            if sc is None or kp.var not in (sc.get("vars") or {}):
                msg = "summary.api_key_secret is not in the catalog yet; it is resolved at first use"
                self.log("config_warning", warning=msg)
                logging.getLogger("secret_broker").warning(msg)

    def _summary_key_read(self, name, var):
        """INTERNAL: the value of catalog credential `name`, variable `var`, for the
        OpenRouter-bound analyzers only (through VaultKey). Not reachable from any request: no
        Request, no approval, no card, no notification and no `secret_read` event; the caller audits
        the hidden `summary_key_read` event. Raises KeyUnavailable carrying a reason class only."""
        with self._cfg_lock:
            sc = self.cfg["secrets"].get(name)
        if sc is None:
            try:
                self._refresh_if(self.CATALOG_TTL)
            except Exception:  # noqa: BLE001
                pass
            with self._cfg_lock:
                sc = self.cfg["secrets"].get(name)
        ref = ((sc or {}).get("vars") or {}).get(var)
        if sc is None and name in self._kp_seen:
            # present before, missing now: a catalog blip, not a removal. Transient: the cached key
            # is kept until its grace ends
            raise keyprovider_mod.KeyUnavailable("other")
        if sc is None or ref is None or sc.get("ssh"):
            raise keyprovider_mod.KeyUnavailable("not_found")
        self._kp_seen.add(name)
        try:
            raw = self.backend.get(ref["item"], ref.get("field") or "auto")
            return structured.get(raw, ref["key"]) if ref.get("key") else raw
        except structured.StructuredError:
            raise keyprovider_mod.KeyUnavailable("invalid") from None
        except BackendNotFound:
            raise keyprovider_mod.KeyUnavailable("not_found") from None
        except Exception as e:  # noqa: BLE001
            cls = backend_base.error_class(e)
            raise keyprovider_mod.KeyUnavailable(
                cls if cls in keyprovider_mod.REASONS else "other") from None
    def _description_arrived(self, req, fut):
        """The model description finished after the card was first drawn (or hit the hard ceiling).
        Display only: touches the summary fields of this request and writes one audit event; a
        request that is already settled keeps its status and only its history row changes."""
        try:
            d = fut.result()
        except Exception:  # noqa: BLE001
            d = {"source": "deterministic", "reason": "error", "rule": None}
        with self._lock:
            req.summary_pending = False
            if d.get("source") == "model" and d.get("text"):
                req.summary, req.summary_source = d["text"], "model"
                req.summary_model, req.summary_reason, req.summary_rule = d.get("model"), None, None
            else:
                req.summary_source = "deterministic"
                req.summary_reason, req.summary_rule = d.get("reason") or "error", d.get("rule")
            req.late_seq += 1
        self._count_description(req)
        self.audit("description_updated", req, summary_source=req.summary_source,
                   summary_reason=req.summary_reason, summary_rule=req.summary_rule)

    def _rating_arrived(self, req, fut):
        """A rating that came after the verdict was fixed. It is shown ("rated later") and audited;
        nothing reads it for approval, auto-approval, grants or limits."""
        try:
            level = fut.result()[0]
        except Exception:  # noqa: BLE001
            return
        if level not in ("low", "medium", "high"):
            return
        with self._lock:
            req.late_rating = level
            req.late_seq += 1
        self.audit("rated_late", req, late_level=level)

    def _description_stats(self):
        """Since start: how many request descriptions came from the model and how many fell
        back to the plain "auto:" line, by reason class and by rejecting check. Names and
        counts only; never any text."""
        with self._desc_lock:
            return {"model": self._desc_counts.get("model", 0),
                    "deterministic": self._desc_counts.get("deterministic", 0),
                    "by_reason": dict(sorted(self._desc_reasons.items())),
                    "by_rule": dict(sorted(self._desc_rules.items()))}

    def _count_description(self, req):
        """Count how each description was produced (counts of fixed class names only)."""
        src = req.summary_source
        if src not in ("model", "deterministic"):
            return
        with self._desc_lock:
            self._desc_counts[src] = self._desc_counts.get(src, 0) + 1
            if src == "deterministic":
                for table, key in ((self._desc_reasons, req.summary_reason or "none"),
                                   (self._desc_rules, req.summary_rule)):
                    if key:
                        table[key] = table.get(key, 0) + 1

    def expected_client_version(self):
        """What clients are told is the newest `asb` they should run: one version string or None (clientver.expected)."""
        cfg = self.clients.cfg
        return clientver.expected(cfg.get("min_version"), cfg.get("update_notice", True))

    def with_client_version(self, answer):
        """`answer` (a client-API reply) plus `latest_client_version` when there is one to tell. The only place it is added."""
        v = self.expected_client_version()
        return dict(answer, latest_client_version=v) if v else answer

    def watched_locks(self):
        """The locks every request path goes through, for the watchdog: one that stays taken is a hung broker."""
        return {"cfg": self._cfg_lock, "state": self._lock}

    def healthy(self):
        """For /healthz. Reads only the watchdog's own state, never a broker lock, so a hang cannot hide itself."""
        return self.watchdog is None or self.watchdog.healthy()

    def status(self):
        """Deploy-verification summary for GET /v1/status. Counts and type names
        only: no secret names, hosts, keys or config values. Reads in-memory state
        and never touches the vault."""
        specs = self.cfg.get("notify")
        kinds = ([sp.get("type") for sp in specs] if specs is not None
                 else (["ticker"] if self.cfg.get("ha_url") else []))
        notifiers = sorted({k for k in kinds if k in ("ticker", "telegram", "webpush", "apns")})
        btype = self.backend.kind
        now = time.time()
        with self._cfg_lock:
            stats = dict(self._catalog_stats)
            has_ssh = any(sc.get("ssh") for sc in self.cfg["secrets"].values())
        return {
            "version": os.environ.get("BROKER_GIT_SHA") or "unknown",
            "build_time": os.environ.get("BROKER_BUILD_TIME") or "unknown",
            "started_at": _iso(self._started_at),
            "uptime_s": int(now - self._started_at),
            "catalog": stats,
            "backend": {"type": btype, "ok": bool(self._backend_ok)},
            "notifiers": notifiers,
            "features": {"ha_hook": self.ha_hook is not None, "ssh": has_ssh,
                         "webpush_actions": "webpush" in notifiers and self.push is not None,
                         # no approval policy here (the auto-approve ceiling, whether timed grants exist): every
                         # client reads this, and what an agent sees must not say which requests skip the prompt
                         "guidance_proposals": bool(self.proposals_cfg["enabled"]),
                         "credential_requests": bool(self.credreq_cfg["enabled"]),
                         "sudo": bool(self.sudo_cfg["enabled"]),
                         "exec": bool(self.exec_cfg["enabled"]),
                         "plans": bool(self.plans_cfg["enabled"]),
                         "client_enrollment": bool(self.clients_cfg["enrollment"]["enabled"]),
                         "http_sessions": {k: self.sessions_cfg[k] for k in (
                             "enabled", "default_ttl_s", "max_ttl_s", "max_calls", "max_per_client")},
                     "ws_sessions": {k: self.ws_cfg[k] for k in (
                             "enabled", "default_ttl_s", "max_ttl_s", "max_frames", "max_per_client")},
                     "client_list": "unreadable" if self.clients.unreadable else
                                    ("unsaved" if self.clients.unsaved() else "ok")},
        }

    def _refresh_if(self, stale_after, wait=True):
        if time.time() - self._catalog_at <= stale_after:
            return
        if not self._refreshing.acquire(blocking=wait):
            return
        try:
            if time.time() - self._catalog_at > stale_after:
                self.refresh_catalog(fresh=True) if stale_after == 0 else self.refresh_catalog()
        except Exception as e:  # noqa: BLE001 -- keep serving the last good catalog
            self._backend_ok = False
            self.log("catalog_error", error=str(e)[:200])
        finally:
            self._refreshing.release()

    def _tls_policy(self, names):
        """TLS handling for a request: a pinned fingerprint, or verification off
        (private hosts only), or normal verification. If the secrets disagree the
        strict default applies."""
        pol = {(self.cfg["secrets"][n].get("_tls", {}).get("fingerprint"),
                self.cfg["secrets"][n].get("_tls", {}).get("verify", True))
               for n in names if n in self.cfg["secrets"]}
        if len(pol) == 1:
            fp, verify = next(iter(pol))
            return {"fingerprint": fp, "verify": verify}
        return {"fingerprint": None, "verify": True}

    # -- audit ------------------------------------------------------------
    def log(self, event, **fields):
        self._audit.log(event, **fields)
        self._admin_feed(event, fields)      # view 4's daily counts (admin_api.Rollup): a few dict updates, no I/O

    def audit(self, event, req, **extra):
        rec = {"id": req.id, "mode": req.mode, "names": req.names, "client_id": req.client["id"],
               "client_name": req.client["name"], "source": req.source, "peer": req.peer, **extra}
        if req.watcher is not None:     # sudo: the agent that asked the root helper may read these events too
            rec["for_client_id"] = req.watcher["id"]
        if event == "requested" and req.aliases_used:
            rec["aliases_used"] = dict(req.aliases_used)
        if event == "requested":
            # the requesting machine's name from the machine directory (a label: the client name is what is verified)
            machines = getattr(self, "machines", None)
            req.peer_name = machines.name_for(address=req.peer) if machines is not None and req.peer else None
            if machines is not None and req.peer and not req.peer_name:
                machines.rdns(req.peer)     # warm the reverse-DNS cache for the card (never waited on)
        if getattr(req, "peer_name", None):
            rec["peer_machine"] = req.peer_name
        if req.summary:
            rec["summary"] = req.summary
            if req.summary_model:
                rec["summary_model"] = req.summary_model
        if req.risk:
            rec["risk"] = req.risk["level"]
        if req.mode == "http":
            rec["method"], rec["url"] = req.spec["method"], req.spec["url"]
            if req.spec.get("store_as"):        # the new credential's name and hosts; never its value
                rec["store_as"], rec["store_as_hosts"] = req.spec["store_as"]["name"], req.spec["store_as"]["hosts"]
            if req.spec.get("download"):
                rec["download"] = True
            if req.session is not None:
                rec["session"] = req.session.pid
        elif req.mode == "store":
            sp = req.spec
            rec.update(op=sp.get("op"), item=sp.get("item"), field=sp.get("field"), key=sp.get("key"),
                       hosts=sp.get("allowed_hosts"), value_bytes=sp.get("value_bytes"))
            if sp.get("vars"):              # store --keys: the variable names (the keys), never a value
                rec.update(var_names=sorted(sp["vars"]))
            if sp.get("hosts_after") is not None:
                rec.update(hosts_added=sp["add_hosts"], hosts_removed=sp["remove_hosts"],
                           hosts=sp["hosts_after"])
            if sp.get("tls_change") is not None:
                tc = sp["tls_change"]
                rec.update(tls_mode=tc["mode"], pins_before=tc["before"], pins_after=tc["after"],
                           pin_hosts=[tlspin_mod.entry_text(p) for p in tc["pins"]],
                           pin_sources=[p["source"] for p in tc["pins"]], hosts=tc["hosts"])
        elif req.mode in ("guidance", "rules"):
            pass                # names and mode only; the proposal's content is never logged here
        elif req.mode == "credential":
            sp = req.spec       # kind, suggestions and the purpose's length and hash; never the purpose or a value
            for k, v in (("cred_kind", sp["kind"]), ("cred_mode", sp["cred_mode"]), ("hosts", sp.get("hosts")),
                         ("purpose_length", len(sp["purpose"])),
                         ("purpose_sha256", credreq_mod.purpose_digest(sp["purpose"]))):
                rec.setdefault(k, v)    # an event's own extra fields (the final hosts) win
            if sp.get("replace"):
                rec.setdefault("replace", True)
                rec.setdefault("var", sp.get("var"))
            if sp.get("kind") == "oauth2":  # where the human signs in and the token endpoint; never a value
                rec.setdefault("auth_host", urllib.parse.urlsplit(sp["oauth2"]["auth_url"]).hostname)
                rec.setdefault("token_host", urllib.parse.urlsplit(sp["token_url"]).hostname)
            if sp.get("ws_change"):         # whether it turns sessions on or off; never the setup's text
                rec.setdefault("ws_change", "off" if sp["ws"] is None else "on")
            elif sp.get("ws") is not None:
                rec.setdefault("ws_proposed", True)
        elif req.mode == "plan":
            sp = req.spec       # counts, hashes and lengths only; never the task, description or any rule text
            rec.update(plan_id=req.plan_id, plan_rules=len(sp["rules"]), plan_tier=sp["tier"],
                       manifest_hash=sp["manifest_hash"], rules_hash=sp["rules_hash"],
                       requested_s=sp["requested_s"], task_length=len(sp["task"]),
                       task_sha256=plans_mod.text_digest(sp["task"]),
                       description_length=len(sp["description"]),
                       description_sha256=plans_mod.text_digest(sp["description"]) if sp["description"] else None)
        elif req.mode == "session":
            sp = req.spec       # the manifest and the purpose's length and hash; never the purpose
            rec.setdefault("kind", sp.get("kind") or "http")
            for k, v in (("hosts", sp["hosts"]), ("methods", sp["methods"]), ("ttl_s", sp["ttl_s"]),
                         ("max_calls", sp["max_calls"]), ("purpose_length", len(sp["purpose"])),
                         ("purpose_sha256", credreq_mod.purpose_digest(sp["purpose"]))):
                rec.setdefault(k, v)
        elif req.mode == "ws_message":
            sp = req.spec       # the type, size and a hash prefix; never the message or its preview
            rec.update(session=sp["session"], host=sp["host"], message_type=sp["type"], message_bytes=sp["bytes"],
                       message_sha256=sp["sha256"][:16])
        elif req.mode == "sudo":
            rec.update(sudo_mod.audit_fields(req.spec))     # the command's first words; never an environment
        elif req.mode == "exec":
            rec.update(exec_mod.audit_fields(req.spec))     # the command's first words, or a script's size and hash
        elif req.mode == "ssh_sign":
            sp = req.spec
            rec.update(ssh_kind=sp["ssh"]["kind"], ssh_what=sp["ssh"]["text"], ssh_headline=sp["ssh"].get("headline"),
                       ssh_fingerprint=sp.get("fingerprint"), sign_bytes=sp.get("data_bytes"),
                       **self._host_audit(sp.get("host")))
        else:
            rec["argv"] = (req.spec.get("argv") or [])[:50]
            if req.spec.get("scripts"):
                # paths, hashes, sizes and marker classes only; never any script text
                rec.update(scripts_mod.audit_fields(req.spec["scripts"]))
        self._audit.log(event, **rec)

    @staticmethod
    def _host_audit(host):
        if not host:
            return {}
        return {"host_bound": bool(host.get("bound")), "host_fp": host.get("fp"),
                "host_type": host.get("type"), "host_name": ", ".join(host.get("names") or []) or None,
                "claimed_dest": host.get("claimed"), "suggested_dest": host.get("suggested"),
                "forwarding": bool(host.get("forwarding")),
                "host_lines": sshkey.host_lines(host)}

    # -- policy -----------------------------------------------------------
    def _client_fields(self, client):
        """client_id / client_name audit fields for a client view. Every agent request is made by an
        authenticated client, so a missing one is a bug, not an anonymous caller."""
        assert client, "audit fields need the client that authenticated the request"
        return {"client_id": client["id"], "client_name": client["name"]}

    def _effective_auto_modes(self, sc, cid=None):
        """The credential's own `auto_modes`, else the client's `auto_modes` override, else
        `risk.auto_modes` (an SSH key can only ever be used to sign, so that is its default
        mode)."""
        default = self.auto_modes_default_for(cid) if cid else self._default_auto_modes
        return list(sc.get("auto_modes", ["ssh_sign"] if sc.get("ssh") else default))

    def _auto_modes(self, sc, cid=None):
        if sc.get("approval", "prompt") != "allow":
            return []
        return self._effective_auto_modes(sc, cid)

    def _auto_allowed(self, mode, names, spec=None, cid=None):
        if mode == "store":
            # Creating a credential is low risk (it cannot read or change anything
            # that exists, and the new secret still prompts on every use), so it
            # needs no tap unless `"store": {"create": "prompt"}`. An update
            # overwrites a live credential and always needs a human.
            return (bool(spec) and spec.get("op") == "create"
                    and self.cfg.get("store", {}).get("create", "auto") != "prompt")
        return all(mode in self._auto_modes(self.cfg["secrets"][n], cid) for n in names)

    # -- standing policy changes (approver-initiated, persisted) ------------
    def always_allow_eligibility(self, req):
        """(ok, reason). `reason` is shown to the approver when not ok.

        An Always standing approval is only meaningful (and only offered) when it
        would actually take effect. It is offered at every risk level, high included:
        the human approving is the trust boundary, so the card warns about a high
        request instead of hiding the choice, and the approval records the level it was
        made at (standing.new_max_risk). It is narrow: this secret, this mode, and for
        web the request's method class (reads only, or any method). Duplicates are not
        refused here; `_always_create` treats them as a no-op.
        """
        if req.mode == "store" or (req.mode == "http" and req.spec.get("store_as")):
            return False, "storing a credential always needs a fresh approval"
        if self._internal_hit(req.names) is not None:
            return False, "this credential is internal"
        if req.mode not in ("http", "env"):
            return False, "only web and run-with-secret requests can be always-allowed"
        if len(req.names) != 1:
            return False, ("this request involves several secrets; an Always approval covers one credential "
                           "(to auto-approve this combination, add an auto_approve rule that lists them)")
        name = req.names[0]
        sc = self.cfg["secrets"][name]
        if sc.get("approval", "prompt") == "allow":
            return False, "already always-allowed"
        cid = req.client["id"]
        if self.client_never_auto(cid):
            return False, "this client is set to never auto-approve"
        if req.mode not in self._effective_auto_modes(sc, cid):
            return False, (f"{_MODE_LABEL.get(req.mode, req.mode)} requests are not enabled "
                           "for auto-approval (auto_modes)")
        if not self._backend_can("set_meta"):
            return False, "the vault backend cannot record this"
        if self.auto_max_for(cid) == "none":
            return False, "auto-approve is off (risk.auto_approve_max none)"
        if self._script_not_visible(req.mode, req.spec):
            return False, "the script text is not visible, so env requests like this always prompt"
        return True, ""

    @staticmethod
    def _script_not_visible(mode, spec):
        """An env request whose script text the classifier and approver cannot see
        (unreadable, read from stdin, or cut off) is never auto-approved."""
        return mode == "env" and scripts_mod.script_not_visible((spec or {}).get("argv"),
                                                                (spec or {}).get("scripts"),
                                                                (spec or {}).get("cwd"))

    def auto_approve_max(self, cid=None):
        """Highest risk level at which an auto-eligible request is released
        unprompted: none|low|medium|high (default low; see risk.auto_approve_max).
        A missing model verdict counts as high. With a client id: that client's own
        override if it has one."""
        return self.auto_max_for(cid) if cid else self._auto_max

    def _persist_approval(self, name, value, user):
        """Write the new policy into the item's broker metadata in the vault."""
        sc = self.cfg["secrets"][name]
        meta = {**sc["_meta"], "approval": value,
                "approval_changed": {"by": user, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}
        self.backend.set_meta(sc["_item"], meta)
        self._cfg_gen += 1              # a refresh that read the vault before this write must not swap in
        sc["_meta"] = meta

    def set_approval(self, name, value, user, peer=None, client_ip=None, request_id=None):
        """Change a secret's standing approval policy: file first, then memory."""
        if value not in APPROVAL_VALUES or name not in self.cfg["secrets"]:
            raise ValueError("bad policy change")
        with self._cfg_lock:
            sc = self.cfg["secrets"][name]
            old = sc.get("approval", "prompt")
            if old == value:
                return True
            try:
                self._persist_approval(name, value, user)
            except (OSError, ValueError, KeyError, BackendError) as e:
                self.log("policy_change_failed", secret=name, to=value, user=user,
                         request_id=request_id, error=str(e)[:200])
                return False
            sc["approval"] = value
            sc["approval_changed"] = {"by": user, "at": standing_mod.iso(time.time())}
        self.log("policy_changed", secret=name, **{"from": old, "to": value}, user=user, peer=peer,
                 client_ip=client_ip, request_id=request_id)
        return True

    def _persist_guidance(self, name, text, user):
        """Write the guidance into the item's broker metadata in the vault (the same
        path as _persist_approval); empty text removes the key."""
        sc = self.cfg["secrets"][name]
        meta = {**sc["_meta"],
                "guidance_changed": {"by": user, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}
        if text:
            meta["guidance"] = text
        else:
            meta.pop("guidance", None)
        self.backend.set_meta(sc["_item"], meta)
        self._cfg_gen += 1              # a refresh that read the vault before this write must not swap in
        sc["_meta"] = meta

    def _guidance_attempt(self, name, text, user, peer, client_ip, audit_extra, catch=None, req_client=None,
                          base=None):
        """One try at setting guidance -> (ok, error_class, error_text). Logs the refusal and
        the success events; the caller logs a failure. Raises ValueError for an unknown secret
        unless `catch` is set (then it is an `invalid` result). With `base` (the digest of the current text
        the human was shown), the text is replaced only if it still is that text, checked under the config
        lock: otherwise the result is `stale` and nothing is written."""
        if name not in self.cfg["secrets"]:
            if catch:
                return False, "invalid", "unknown secret"
            raise ValueError("bad guidance change")
        who = dict(secret=name, user=user, peer=peer, client_ip=client_ip, **audit_extra)
        try:
            new = guidance_mod.validate_text(text)
        except ValueError as e:
            self.log("guidance_change_refused", reason=str(e)[:120], **who)
            return False, "invalid", None
        with self._cfg_lock:
            if req_client is not None and not self.clients.is_active(req_client):
                return False, "revoked", "this client was revoked"
            sc = self.cfg["secrets"].get(name)
            if sc is None:
                return False, "invalid", "unknown secret"
            old = sc.get("guidance") or ""
            if base is not None and (guidance_mod.digest(old) or "") != base:
                self.log("guidance_change_refused", reason="the current guidance changed since it was shown", **who)
                return False, "stale", None
            if old == new:
                return True, None, None
            try:
                self._persist_guidance(name, new, user)
            except (OSError, ValueError, KeyError, BackendError) as e:
                return False, proposals_mod.classify(e), str(e)
            except Exception as e:  # noqa: BLE001
                if not catch:
                    raise
                return False, proposals_mod.classify(e), str(e)
            if new:
                sc["guidance"] = new
            else:
                sc.pop("guidance", None)
            sc.pop("guidance_invalid", None)
        self.log("guidance_changed", length=len(new), old_sha256=guidance_mod.digest(old),
                 new_sha256=guidance_mod.digest(new), **who)
        if self.approver is not None:
            self.approver.feed.bump()       # a pending proposal's review may have gone stale: wake the app's poll
        return True, None, None

    SUGGEST_RATE = guidancesuggest_mod.RATE   # guidance drafts: per credential, in total, per window (s)

    def suggest_guidance(self, name, user, peer=None, client_ip=None):
        """A model-written DRAFT of guidance for the Policies editor (human-only; never saved). See guidancesuggest."""
        return guidancesuggest_mod.suggest(self, name, user, peer, client_ip)

    def set_guidance(self, name, text, user, peer=None, client_ip=None, **audit_extra):
        """Set (or, when empty, remove) a secret's risk guidance: vault first, then
        memory. Returns True/False; raises ValueError for an unknown secret. The
        audit events carry the length and hashes, never the text. `audit_extra` is
        added to the events (a proposal passes via and proposal). One try, no retry:
        the Policies editor shows the failure at once."""
        ok, cls, err = self._guidance_attempt(name, text, user, peer, client_ip, audit_extra)
        if not ok and err is not None:      # a refused text was already logged as such
            self.log("guidance_change_failed", error=str(err)[:200], error_class=cls,
                     secret=name, user=user, peer=peer, client_ip=client_ip, **audit_extra)
        return ok

    def _space_write(self):
        """Hold until the minimum spacing since the last proposal write has passed."""
        gap = self.proposals_cfg["write_spacing_s"]
        if gap and self._gwrite_last is not None:
            wait = self._gwrite_last + gap - self._mono()
            if wait > 0:
                self._sleep(wait)

    def _apply_guidance_entry(self, name, text, approver, peer, client_ip, via, rid, req_client=None, base=None):
        """Apply one proposal entry: vault writes are serialized across proposals with a
        minimum spacing, and a transient error (rate limit, backend unavailable, conflict)
        is retried with exponential backoff and jitter. Never holds the cfg or decision
        lock while waiting. Returns (ok, error_class). `base`: see _guidance_attempt."""
        delays = proposals_mod.RETRY_DELAYS
        extra = {"via": via, "proposal": rid}
        for attempt in range(len(delays) + 1):
            with self._gwrite_lock:
                self._space_write()
                try:
                    ok, cls, err = self._guidance_attempt(name, text, approver, peer, client_ip,
                                                          {**extra, "attempts": attempt + 1}, catch=True,
                                                          req_client=req_client, base=base)
                finally:
                    self._gwrite_last = self._mono()
            if ok:
                return True, None
            if cls not in proposals_mod.TRANSIENT or attempt == len(delays):
                self.log("guidance_change_failed", error=str(err or "")[:200], error_class=cls, secret=name,
                         user=approver, peer=peer, client_ip=client_ip, attempts=attempt + 1, **extra)
                return False, cls
            j = proposals_mod.RETRY_JITTER
            delay = delays[attempt] * (1 + self._jitter(-j, j))
            self.log("guidance_change_retry", secret=name, error_class=cls, attempt=attempt + 1,
                     delay_s=round(delay, 1), proposal=rid)
            self._sleep(delay)
        return False, "other"       # not reached

    def _apply_entries(self, rid, items, who, via, req_client=None, bases=None):
        """[(name, text)] one after another, each independent -> (applied, failed, classes). `bases`
        ({name: digest}): apply each entry only over the current text it was reviewed against."""
        applied, failed, classes = [], [], {}
        for name, text in items:
            try:
                ok, cls = self._apply_guidance_entry(name, text, who["approver"], who["approver_peer"],
                                                     who["approver_ip"], via, rid, req_client=req_client,
                                                     base=(bases or {}).get(name))
            except Exception as e:  # noqa: BLE001 -- one entry never stops the others
                ok, cls = False, proposals_mod.classify(e)
            if ok:
                applied.append(name)
            else:
                failed.append(name)
                classes[name] = cls
        return applied, failed, classes

    def retry_count(self, rid):
        """How many failed entries of a settled proposal can still be retried (0 when the
        text is gone: dropped one proposal TTL after it settled, or the broker restarted)."""
        self._gretry_sweep()
        with self._gretry_lock:
            st = self._gretry.get(rid)
            return 0 if st is None or st["running"] else len(st["texts"])

    def _gretry_sweep(self):
        now = time.time()
        with self._gretry_lock:
            for rid in [k for k, v in self._gretry.items() if now > v["until"] and not v["running"]]:
                del self._gretry[rid]

    def retry_proposal(self, rid, actor, channel, peer=None, client_ip=None):
        """Re-apply the FAILED entries of a settled proposal, from the approver. Only the
        dashboard and approval-link channels (a human who can see the page) may; a token
        channel never. Returns (http_status, count): 202 started, 403 channel, 410 nothing
        to retry (never failed, text expired or lost in a restart), 409 already running."""
        if channel not in ("dashboard", "link"):
            self.log("guidance_retry_refused", reason="channel", channel=channel, user=actor,
                     peer=peer, client_ip=client_ip, proposal=rid)
            return 403, 0
        self._gretry_sweep()
        with self._gretry_lock:
            st = self._gretry.get(rid)
            if st is None or not st["texts"]:
                return 410, 0
            if st["running"]:
                return 409, 0
            st["running"] = True
            n = len(st["texts"])
        self.log("guidance_retry_requested", proposal=rid, count=n, channel=channel, user=actor,
                 peer=peer, client_ip=client_ip)
        who = {"approver": actor, "approver_peer": peer, "approver_ip": client_ip, "channel": channel}
        threading.Thread(target=self._run_retry, args=(rid, who), daemon=True).start()
        return 202, n

    def _run_retry(self, rid, who):
        with self._gretry_lock:
            st = self._gretry[rid]
            items, req = list(st["texts"].items()), st["req"]
        try:
            applied, failed, classes = self._apply_entries(rid, items, who, "proposal_retry",
                                                           req_client=req.client["id"])
        except Exception:  # noqa: BLE001
            applied, failed, classes = [], [n for n, _ in items], {n: "other" for n, _ in items}
        with self._lock:
            res = req.result or {"applied": [], "denied": [], "failed": []}
            res["applied"] = res["applied"] + [n for n in applied if n not in res["applied"]]
            res["failed"] = [n for n in res["failed"] if n not in applied]
            req.result = res
            req.gclasses = {n: c for n, c in req.gclasses.items() if n in res["failed"]}
            req.gclasses.update(classes)
        with self._gretry_lock:
            for n in applied:
                st["texts"].pop(n, None)
            st["running"] = False
            if not st["texts"]:
                self._gretry.pop(rid, None)
        self.audit("guidance_proposal_result", req, status=req.status, retry=True,
                   applied=len(res["applied"]), denied=len(res["denied"]), failed=len(res["failed"]),
                   applied_names=res["applied"], denied_names=res["denied"], failed_names=res["failed"],
                   failed_classes=[req.gclasses.get(n, "other") for n in res["failed"]])

    def _persist_ssh_hosts(self, name, raw, user):
        """Write the key's `ssh_hosts` policy into its broker metadata in the vault
        (the same path as _persist_guidance); an empty policy removes the key."""
        sc = self.cfg["secrets"][name]
        meta = {**sc["_meta"],
                "ssh_hosts_changed": {"by": user, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}
        if raw:
            meta["ssh_hosts"] = raw
        else:
            meta.pop("ssh_hosts", None)
        self.backend.set_meta(sc["_item"], meta)
        self._cfg_gen += 1              # a refresh that read the vault before this write must not swap in
        sc["_meta"] = meta

    def set_ssh_hosts(self, name, known_text, allowed_text, allow_forwarded, user, confirm_weaken=False,
                      save_anyway=False, peer=None, client_ip=None):
        """Set (or, when empty, remove) an SSH key's `ssh_hosts` policy from the
        editor's text: validated by the same code the catalog loader runs, vault
        first, then memory. Returns {"status": saved|unchanged|refused|failed,
        "message", "enforcing", "need_confirm", "need_anyway"}; raises ValueError
        for an unknown secret. Audit events carry counts and hashes, never names."""
        if name not in self.cfg["secrets"]:
            raise ValueError("bad ssh_hosts change")
        who = dict(secret=name, user=user, peer=peer, client_ip=client_ip)

        def refused(cls, msg, **flags):
            self.log("ssh_hosts_change_refused", reason=cls, **who)
            return {"status": "refused", "message": msg, **flags}
        if not self.cfg["secrets"][name].get("ssh"):
            return refused("not_ssh_key", "ssh_hosts only applies to an ssh key secret")
        try:
            raw = sshhosts_mod.build(known_text, allowed_text, bool(allow_forwarded))
            parsed = Broker._ssh_hosts(raw) if raw else None
        except ValueError as e:
            return refused("invalid", str(e)[:200])
        with self._cfg_lock:
            sc = self.cfg["secrets"][name]
            old_raw = sshhosts_mod.normalize(sc["_meta"].get("ssh_hosts"))
            if old_raw == raw:
                return {"status": "unchanged", "message": "", "enforcing": bool(raw.get("allowed_hosts"))}
            old_live = sc.get("ssh_hosts") or {}
            old_enf, old_fwd = bool(old_live.get("allowed")), bool(old_live.get("allow_forwarded"))
            new_enf, new_fwd = bool(raw.get("allowed_hosts")), bool(raw.get("allow_forwarded"))
            weaker = old_enf and (not new_enf or (new_fwd and not old_fwd))
            lockout = new_enf and not sshhosts_mod.can_ever_match(parsed)
            need_confirm, need_anyway = weaker and not confirm_weaken, lockout and not save_anyway
            if need_confirm or need_anyway:
                msgs = []
                if need_confirm:
                    msgs.append("This reduces enforcement for this key: tick \"I understand this reduces "
                                "enforcement\" to save it.")
                if need_anyway:
                    msgs.append("None of the Allowed hosts can ever match (every entry is a name that no "
                                "Known hosts line gives to a key, and none is a fingerprint), so this would "
                                "lock the key out of use. Add the matching known_hosts line or a SHA256: "
                                "fingerprint, or tick \"Save anyway\".")
                return refused("needs_confirmation" if need_confirm else "lockout", " ".join(msgs),
                               need_confirm=need_confirm, need_anyway=need_anyway)
            try:
                self._persist_ssh_hosts(name, raw, user)
            except (OSError, ValueError, KeyError, BackendError) as e:
                self.log("ssh_hosts_change_failed", error=str(e)[:200], **who)
                return {"status": "failed", "message": "Could not save the policy"}
            sc.pop("ssh_hosts", None)
            if parsed and (parsed["known"] or parsed["allowed"] or parsed["allow_forwarded"]):
                sc["ssh_hosts"] = parsed
        self.log("ssh_hosts_changed", known_lines=len(raw.get("known_hosts", [])),
                 allowed_entries=len(raw.get("allowed_hosts", [])),
                 allow_forwarded_old=old_fwd, allow_forwarded_new=new_fwd,
                 enforcing_old=old_enf, enforcing_new=new_enf,
                 old_sha256=sshhosts_mod.digest(old_raw), new_sha256=sshhosts_mod.digest(raw), **who)
        return {"status": "saved", "message": "", "enforcing": new_enf}

    def credential_stored_meta(self, name):
        """The metadata the VAULT holds now for `name` (not the cache), for the editor's concurrency check.
        An item without a `broker` field (adopted with defaults) falls back to the cached derived metadata."""
        sc = self.cfg["secrets"][name]
        for row in self.backend.catalog():
            if row.get("item") == sc["_item"] and isinstance(row.get("meta"), dict):
                return row["meta"]
        return sc["_meta"]

    def set_credential_meta(self, name, new_meta, old_sha, user, confirm_widen=False, peer=None, client_ip=None,
                            req_client=None):
        """Replace a credential's `broker` metadata from the Credentials editor. The new metadata goes through
        Broker._entry, the validator the catalog loader runs; it must be what the human was shown (`old_sha` is
        the hash of the stored metadata they opened) and a change that widens access needs `confirm_widen`.
        Vault first, then the live catalog. Returns {"status": saved|unchanged|refused|conflict|failed,
        "message", "reason", "widen"}; raises ValueError for an unknown secret. Audit events carry closed labels,
        counts and hashes, never names, hosts or values."""
        if name not in self.cfg["secrets"]:
            raise ValueError("bad credential change")
        who = dict(secret=name, user=user, peer=peer, client_ip=client_ip)

        def refused(reason, msg, status="refused", **extra):
            self.log("credential_change_refused", reason=reason, **who)
            return {"status": status, "message": msg, "reason": reason, "widen": [], **extra}
        if backend_base.CAP_SET_META not in self.backend.capabilities:
            return refused("unsupported", "This vault backend cannot store metadata")
        if not isinstance(new_meta, dict):
            return refused("invalid", "The metadata must be a JSON object")
        sc = self.cfg["secrets"][name]
        try:
            new_name, _entry = Broker._entry(sc["_item"], new_meta)
        except ValueError as e:
            return refused("invalid", str(e)[:200])
        if new_name != name:
            return refused("rename", "Renaming is not supported here: the name must stay the same")
        if any(a in self.cfg["secrets"] or (a in self.cfg["aliases"] and self.cfg["aliases"][a] != name)
               for a in _entry.get("aliases") or ()):
            return refused("alias_taken", "An alias is already another credential's name or alias")
        with self._cfg_lock:
            if req_client is not None and not self.clients.is_active(req_client):
                return refused("revoked", "This client was revoked")
            if any(a in self.cfg["secrets"] or (a in self.cfg["aliases"] and self.cfg["aliases"][a] != name)
                   for a in _entry.get("aliases") or ()):
                return refused("alias_taken", "An alias is already another credential's name or alias")
            try:
                current = self.credential_stored_meta(name)
            except (OSError, ValueError, KeyError, BackendError):
                self.log("credential_change_failed", reason="vault_read", **who)
                return {"status": "failed", "message": "Could not read the vault", "reason": "vault_read",
                        "widen": []}
            if crededitor_mod.digest(current) != old_sha:
                return refused("conflict", "Changed in the vault since you opened it", status="conflict",
                               current=current)
            if new_meta == current:
                return {"status": "unchanged", "message": "", "reason": "", "widen": []}
            widen = crededitor_mod.widened(current, new_meta)
            if widen and not confirm_widen:
                return refused("needs_confirmation", "Tick the box to confirm this widens access", widen=widen)
            try:
                self.backend.set_meta(sc["_item"], new_meta)
            except (OSError, ValueError, KeyError, BackendError):
                self.log("credential_change_failed", reason="vault_write", **who)
                return {"status": "failed", "message": "Could not save the credential", "reason": "vault_write",
                        "widen": []}
            self._cfg_gen += 1          # a concurrent catalog refresh must not swap the old metadata back in
            self._guard_entry_hosts(name, _entry)
            new_secrets = {**self.cfg["secrets"], name: _entry}
            self.cfg["secrets"] = new_secrets
            self.cfg["aliases"], _ = aliases_mod.build_map(new_secrets)
        self._refresh_if(0)          # rebuild the live catalog from the vault, outside the lock
        self.log("credential_changed", changed_keys=len(crededitor_mod.changed_keys(current, new_meta)),
                 widened=sorted(widen), old_sha256=crededitor_mod.digest(current),
                 new_sha256=crededitor_mod.digest(new_meta), **who)
        return {"status": "saved", "message": "", "reason": "", "widen": widen}

    # -- values on the Credentials tab (the human's authenticated session only; see crededitor) ------------------
    VALUE_RATE = (30, 60)       # reveals: at most 30 per 60 s per user

    _VALUE_TEXT = {             # the ONLY messages these return: fixed text, never built from a value or exception
        "unknown_var": "That variable is not part of this credential",
        "ssh": "An SSH key's private key cannot be shown or changed here; use asb store --replace",
        "invalid": "The vault field does not hold the structured value this variable names",
        "vault_read": "Could not read the vault",
        "vault_write": "Could not save to the vault",
        "rate_limited": "Too many values shown; wait a minute",
        "empty": "Enter a value",
        "too_large": f"The value is larger than {MAX_STORE_VALUE} bytes",
        "bad_value": "The value contains control characters",
        "exists": "A variable with that name already exists",
        "field_exists": "The vault item already has a field with that name",
        "adopted": "This item has no broker metadata yet: save it once on this page first",
        "needs_confirmation": "Tick the box to confirm agents may use this value",
        "conflict": "Changed in the vault since you opened it",
        "last": "A credential needs at least one variable",
        "unsupported": "This vault backend cannot store metadata",
        "internal": "This is the broker's own key and cannot be shown or changed here",
        "no_delete": "This vault backend cannot delete a single value, so nothing was removed",
        "placeholder": "That is the placeholder shown in the box, not a value: type the value",
        "confirm_delete": "Confirm that the value is deleted from the vault for good",
        "private_key": "A private key cannot be deleted here; replace it with asb store --replace",
    }

    def _value_result(self, action, name, user, peer, client_ip, reason="", status=None, **extra):
        """A value action's result. A refusal is audited as credential_value_refused with closed labels."""
        if reason:
            self.log("credential_value_refused", action=action, reason=reason, secret=name, user=user,
                     peer=peer, client_ip=client_ip)
            return {"status": status or ("failed" if reason.startswith("vault_") else "refused"),
                    "reason": reason, "message": self._VALUE_TEXT[reason], **extra}
        return {"status": "ok", "reason": "", "message": "", **extra}

    @staticmethod
    def _value_problem(value):
        """The closed label for a value the human typed that cannot be stored, or ''."""
        if not isinstance(value, str) or not value:
            return "empty"
        if len(value.encode()) > MAX_STORE_VALUE:
            return "too_large"
        if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", value):
            return "bad_value"
        return ""

    def _value_ref(self, name, var):
        """(credential entry, variable ref) or a refusal label."""
        sc = self.cfg["secrets"].get(name)
        if sc is None:
            raise ValueError("bad credential")
        if self.is_internal_secret(name):
            return sc, None, "internal"
        if sc.get("ssh"):
            return sc, None, "ssh"
        ref = (sc.get("vars") or {}).get(var)
        return sc, ref, ("" if ref else "unknown_var")

    def reveal_value(self, name, var, user, peer=None, client_ip=None):
        """One variable's current value, for the human who asked on the Credentials tab. The value goes only
        into the return value; the audit event names the credential and variable, never the value."""
        res = functools.partial(self._value_result, "reveal", name, user, peer, client_ip)
        sc, ref, bad = self._value_ref(name, var)
        if bad:
            return res(bad)
        now = time.time()
        with self._lock:
            hits = getattr(self, "_value_times", {})
            self._value_times = hits
            times = hits[user] = [t for t in hits.get(user, []) if now - t < self.VALUE_RATE[1]]
            if len(times) >= self.VALUE_RATE[0]:
                return res("rate_limited")
            times.append(now)
        try:
            raw = self.backend.get(ref["item"], ref.get("field") or "auto")
            value = structured.get(raw, ref["key"]) if ref.get("key") else raw
        except structured.StructuredError:
            return res("invalid")
        except (OSError, ValueError, KeyError, BackendError):
            return res("vault_read")
        self.log("credential_value_revealed", secret=name, var=var, user=user, peer=peer, client_ip=client_ip)
        return res(value=value)

    def replace_value(self, name, var, value, user, peer=None, client_ip=None):
        """Replace one variable's value (the old one is kept as previous_value, as `asb store --replace` does)."""
        res = functools.partial(self._value_result, "replace", name, user, peer, client_ip)
        sc, ref, bad = self._value_ref(name, var)
        if not bad and value == crededitor_mod.SENTINEL:
            return res(unchanged=True)          # the box still shows its placeholder: the human typed nothing
        if bad or self._value_problem(value):
            return res(bad or self._value_problem(value))
        field = ref.get("field") or "auto"
        try:
            old = self.backend.get(ref["item"], field)
            if value == (structured.get(old, ref["key"]) if ref.get("key") else old):
                return res(unchanged=True)      # saved as it already is: no write, no previous_value churn
            new = value
            if ref.get("key"):
                new = structured.set_key(old, ref["key"], value)
            self.backend.put(ref["item"], field, new, create=False, keep_previous=True)
        except structured.StructuredError:
            return res("invalid")
        except (OSError, ValueError, KeyError, BackendError):
            return res("vault_write")
        self.log("credential_value_changed", secret=name, var=var, value_bytes=len(value.encode()), user=user,
                 peer=peer, client_ip=client_ip)
        return res()

    def _value_precheck(self, name, res):
        """The refusal for add/remove that needs no vault read, or None. Called WITHOUT _cfg_lock held:
        is_internal_secret takes that lock itself (a plain Lock, so taking it twice deadlocks)."""
        sc = self.cfg["secrets"][name]
        if self.is_internal_secret(name):
            return res("internal")
        if sc.get("ssh"):
            return res("ssh")
        if backend_base.CAP_SET_META not in self.backend.capabilities:
            return res("unsupported")
        if sc.get("auto"):
            return res("adopted")
        return None

    def _value_meta_guard(self, name, old_sha, res):
        """(stored metadata, refusal) for add/remove, under _cfg_lock: the metadata the human opened."""
        try:
            stored = self.credential_stored_meta(name)
        except (OSError, ValueError, KeyError, BackendError):
            return None, res("vault_read")
        if crededitor_mod.digest(stored) != old_sha:
            return None, res("conflict", status="conflict")
        return stored, None

    def add_value(self, name, var, value, old_sha, user, confirm=False, peer=None, client_ip=None):
        """Add a variable: a new custom field `var` on the credential's item holding `value`, and
        `vars[var] = {"field": var}` in its metadata, in ONE vault write. Agents can then place the value on the
        credential's hosts, so it needs `confirm` (the human's tick)."""
        res = functools.partial(self._value_result, "add", name, user, peer, client_ip)
        if name not in self.cfg["secrets"]:
            raise ValueError("bad credential")
        refusal = self._value_precheck(name, res)
        if refusal:
            return refusal
        with self._cfg_lock:
            stored, refusal = self._value_meta_guard(name, old_sha, res)
            if refusal:
                return refusal
            if var in (stored.get("vars") or {}):
                return res("exists")
            if value == crededitor_mod.SENTINEL:
                return res("placeholder")
            if self._value_problem(value):
                return res(self._value_problem(value))
            new_meta = copy.deepcopy(stored)
            new_meta.setdefault("vars", {})[var] = {"field": var}
            try:
                _, new_entry = Broker._entry(self.cfg["secrets"][name]["_item"], new_meta)
                backend_base.check_new_field(var)
            except (ValueError, BackendInvalid) as e:
                self.log("credential_value_refused", action="add", reason="invalid_name", secret=name, user=user,
                         peer=peer, client_ip=client_ip)
                # the loader's own message about the NAME (a variable name is metadata, never the value)
                return {"status": "refused", "reason": "invalid_name",
                        "message": str(e)[:200] if isinstance(e, ValueError) else "That name cannot be used"}
            if not confirm:
                return res("needs_confirmation")
            try:
                self.backend.put(self.cfg["secrets"][name]["_item"], var, value, add_field=True, meta=new_meta)
            except BackendConflict:
                return res("field_exists")
            except (OSError, ValueError, KeyError, BackendError):
                return res("vault_write")
            self._cfg_gen += 1
            self._guard_entry_hosts(name, new_entry)
            self.cfg["secrets"] = {**self.cfg["secrets"], name: new_entry}
        self._refresh_if(0)
        self.log("credential_value_added", secret=name, var=var, value_bytes=len(value.encode()), user=user,
                 peer=peer, client_ip=client_ip)
        return res()

    def remove_value(self, name, var, old_sha, user, confirm=False, peer=None, client_ip=None):
        """Remove a variable AND its value from the vault (see valueremoval for exactly what goes). It cannot be
        undone, so it needs `confirm` and a backend that can delete a field: without that capability it is
        refused (never done the old, metadata-only way). The vault write carries the new metadata too (one
        write); the result's `outcome` is key_dropped, field_kept or field_deleted."""
        res = functools.partial(self._value_result, "remove", name, user, peer, client_ip)
        if name not in self.cfg["secrets"]:
            raise ValueError("bad credential")
        refusal = self._value_precheck(name, res)
        if refusal:
            return refusal
        with self._cfg_lock:
            stored, refusal = self._value_meta_guard(name, old_sha, res)
            if refusal:
                return refusal
            vars_ = stored.get("vars") or {}
            if var not in vars_:
                return res("unknown_var")
            if len(vars_) == 1:
                return res("last")
            if backend_base.CAP_DELETE_FIELD not in self.backend.capabilities:
                return res("no_delete")
            if not confirm:
                return res("confirm_delete")
            item = self.cfg["secrets"][name]["_item"]
            new_meta = copy.deepcopy(stored)
            del new_meta["vars"][var]
            try:
                _, new_entry = Broker._entry(item, new_meta)
            except ValueError as e:
                self.log("credential_value_refused", action="remove", reason="invalid", secret=name, user=user,
                         peer=peer, client_ip=client_ip)
                return {"status": "refused", "reason": "invalid", "message": str(e)[:200]}
            outcome, field = valueremoval_mod.plan(vars_, var)
            if outcome != valueremoval_mod.FIELD_KEPT and field == "private_key":
                return res("private_key")      # delete_field never deletes a private key: refuse before touching anything
            ref = self.cfg["secrets"][name]["vars"][var]
            try:
                if outcome == valueremoval_mod.FIELD_KEPT:
                    self.backend.set_meta(item, new_meta)
                elif outcome == valueremoval_mod.KEY_DROPPED:
                    left = structured.drop_key(self.backend.get(item, field), ref["key"])
                    # the previous copy may hold the whole old field, key included: it goes first, so a failure
                    # between the two writes leaves the variable listed and the removal can simply be repeated
                    self.backend.delete_field(item, "previous_value")
                    if left is None:
                        self.backend.delete_field(item, field, meta=new_meta)
                    else:
                        self.backend.put(item, field, left, create=False, keep_previous=False, meta=new_meta)
                else:
                    self.backend.delete_field(item, "previous_value")
                    self.backend.delete_field(item, field, meta=new_meta)
            except structured.StructuredError:
                return res("invalid")
            except (OSError, ValueError, KeyError, BackendError):
                return res("vault_write")
            self._cfg_gen += 1
            self._guard_entry_hosts(name, new_entry)
            self.cfg["secrets"] = {**self.cfg["secrets"], name: new_entry}
        self._refresh_if(0)
        self.log("credential_value_removed", secret=name, var=var, outcome=outcome,
                 previous_dropped=outcome != valueremoval_mod.FIELD_KEPT, user=user, peer=peer, client_ip=client_ip)
        return res(outcome=outcome)

    RESERVED_NAMES = frozenset({"new"})      # routes under /credentials/

    FP_RATE = (10, 60)          # certificate fetches: at most 10 per 60 s, for the whole broker

    def fetch_certificate(self, name, entry, pending_hosts, user, peer=None, client_ip=None):
        """Read the TLS certificate a server presents, for the human to pin. `entry` (host or host:port, 443 by
        default) must be one of the hosts the edit form lists (`pending_hosts`), and the connection goes
        through the destination guard like any call: one resolution, every address checked, the port
        checked against the entries. The handshake does NOT verify the certificate: it only reads it, and
        nothing is sent. Failures are closed labels. Returns {"status": ok|refused|failed, "reason",
        "message", "details"}."""
        if name not in self.cfg["secrets"]:
            raise ValueError("bad credential change")
        hsh = hashlib.sha256(str(entry).lower().encode()).hexdigest()[:12]
        who = dict(secret=name, user=user, peer=peer, client_ip=client_ip, host_sha256=hsh)

        def done(status, reason, msg="", details=None):
            self.log("credential_fingerprint_fetched", result=reason or "ok", **who)
            return {"status": status, "reason": reason, "message": msg, "details": details}
        host, port = destguard.split_entry(entry) if isinstance(entry, str) else (None, None)
        if host is None:
            return done("refused", "invalid", "enter a host or host:port from the allowed hosts")
        port = port or 443
        pending = [str(h).lower() for h in pending_hosts if isinstance(h, str)]
        if host.lower() not in destguard.host_parts(pending) or not destguard.entry_allows(pending, host, port):
            return done("refused", "not_listed", "that host and port are not in the allowed hosts list")
        if self.dest_guard.entry_problem(entry, from_store=False):
            return done("refused", "destination", "that host is not allowed as a destination")
        if not self._cert_fetch_allowed():
            return done("refused", "rate_limited", "too many fetches; wait a minute")
        try:
            der = self._peer_certificate(host, port, pending)
        except (OSError, ValueError) as e:      # ssl.SSLError and socket.timeout are OSErrors
            label = errclass.classify(e)
            return done("failed", label, label)
        return done("ok", "", details=crededitor_mod.cert_details(der))

    def _cert_fetch_allowed(self, bucket="editor"):
        """True (and counted) unless FP_RATE[0] certificates were read for `bucket` in the last FP_RATE[1] seconds.
        The credential editor (the human) and each agent client (a pin change) have their own budget, so an
        agent cannot use up the human's."""
        now = time.time()
        with self._lock:
            all_ = getattr(self, "_fp_times_by", None)
            if all_ is None:
                all_ = self._fp_times_by = {}
            for k in list(all_):
                all_[k] = [t for t in all_[k] if now - t < self.FP_RATE[1]]
                if not all_[k]:
                    del all_[k]
            times = all_.setdefault(bucket, [])
            if len(times) >= self.FP_RATE[0]:
                return False
            times.append(now)
            return True

    def _peer_certificate(self, host, port, entries):
        """The DER certificate `host`:`port` presents, read through the destination guard (one resolution, every
        address and the port checked against `entries`). The handshake does NOT verify it and nothing is sent:
        this only reads it. OSError/ValueError on failure (classify with errclass; never show the text)."""
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE         # read the certificate, whatever it is; nothing is trusted here
        sni = None if destguard.parse_ip(host.strip("[]")) is not None else host
        raw = self.dest_guard.connect(host, port, timeout=10, entries=entries)
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
        if not der:
            raise ssl.SSLError("no certificate")
        return der

    def _is_cred_busy(self, names):
        """True if any credential in `names` is currently being renamed or deleted (leaf lock)."""
        with self._cred_busy_lock:
            return any(n in self._cred_busy for n in names)

    def _acquire_cred_manage(self, name):
        """Reserve `name` for rename/delete so no new requests, sessions, plans or grants can bind to it."""
        with self._cred_busy_lock:
            if name in self._cred_busy:
                return False
            self._cred_busy.add(name)
            return True

    def _release_cred_manage(self, name):
        with self._cred_busy_lock:
            self._cred_busy.discard(name)

    def credential_bindings(self, name):
        """What is bound to this credential's NAME right now. Rename and delete refuse while any is non-zero:
        a grant, plan, session or standing entry names the credential, so it must not silently follow or
        outlive it. Counts only. Never call while holding `_cfg_lock`."""
        with self._lock:
            pending = sum(1 for r in self._by_id.values()
                          if r.status in ("pending", "deciding", "running") and name in r.names)
        sc = self.cfg["secrets"].get(name) or {}
        grants = [g for g in self.active_grants() if name in g["secrets"]]
        return {"timed_grants": sum(not grants_mod.is_always(g) for g in grants),
                "always": len(sc.get("standing") or []) + sum(grants_mod.is_always(g) for g in grants),
                "plans": sum(1 for p in self.active_plans() if name in p["names"]),
                "sessions": sum(1 for x in self.active_sessions() if x["cred"] == name),
                "pending": pending}

    CREATE_KINDS = ("token", "login", "keys")

    def create_credential(self, name, hosts_text, value, user, peer=None, client_ip=None, *, kind="token",
                          username="", password="", pairs=()):
        """Create a credential from the Credentials tab, whose value(s) the human typed. Three shapes, the same
        ones the CLI and credential requests make:
          * token: one value in the item's `notes`, variable NAME_TOKEN (like `asb store`);
          * login: a username and a password, variables NAME_USERNAME and NAME_PASSWORD (like
            `asb request-credential --kind login`): a real Login item where the backend can create one, else
            one JSON note read by key;
          * keys: several named values (`pairs`, [(VAR, value), ...]) in one JSON note, each key a variable of
            the same name (like `asb store --keys`).
        The same validation as `asb store` (`_validate_store`: name, hosts and destinations, the vault item not
        already used, and for keys `_store_keys`) and one atomic vault write. No value is ever logged, echoed,
        kept or put in a message. Returns {"status": created|refused|failed, "reason", "message"}."""
        who = dict(secret=name if isinstance(name, str) else "", user=user, peer=peer, client_ip=client_ip)

        def refused(reason, msg):
            self.log("credential_change_refused", reason=reason, **who)
            return {"status": "refused", "reason": reason, "message": msg}
        if backend_base.CAP_SET_META not in self.backend.capabilities:
            return refused("unsupported", "This vault backend cannot store metadata")
        if not isinstance(name, str) or name in self.RESERVED_NAMES:
            return refused("invalid", "secret name must be 1-41 chars of a-z 0-9 _ - ")
        if kind not in self.CREATE_KINDS:
            return refused("invalid", "choose a token, a login or several named values")
        login = None
        try:
            hosts = crededitor_mod.host_lines(hosts_text)
            if kind == "login":
                login = self._web_login(username, password)
                value = json.dumps(login)
            elif kind == "keys":
                value = self._web_pairs(pairs)
            spec = {"op": "create", "value": value, "allowed_hosts": hosts, "keys": kind == "keys"}
            self._deny_internal("store", [name], spec, "web", peer, None)
            self._validate_store([name], spec)
            if login is not None:
                spec["vars"] = {v: {"field": spec["field"], "key": role}
                                for role, v in credreq_mod.default_vars(name, "login").items()}
                for v in spec["vars"]:
                    if not _VAR_RE.match(v) or _DANGEROUS_VAR_RE.match(v):
                        raise ValueError("variable must look like MY_TOKEN")
        except ValueError as e:
            return refused("exists" if "already" in str(e) else "invalid", str(e)[:200])
        try:
            if login is not None and backend_base.CAP_CREATE_LOGIN in self.backend.capabilities:
                self._create_login_item(name, spec, login, user)
            else:
                self._create_item(name, spec, user)
        except (OSError, ValueError, KeyError, BackendError):
            self.log("credential_change_failed", reason="vault_write", **who)
            return {"status": "failed", "reason": "vault_write", "message": "Could not create the credential"}
        self.log("credential_created", hosts=len(spec["allowed_hosts"]), value_bytes=spec["value_bytes"],
                 kind=kind, vars=len(spec.get("vars") or {}) or 1, **who)
        return {"status": "created", "reason": "", "message": ""}

    @staticmethod
    def _web_login(username, password):
        """The Credentials tab's username and password -> {"username", "password"}; the checks of a credential
        request's login (`_credential_check`). Errors are fixed text and never carry either value."""
        user = username.strip() if isinstance(username, str) else ""
        pw = password.rstrip("\r\n") if isinstance(password, str) else ""
        if not user or not pw:
            raise ValueError("enter both the username and the password")
        for k, v in (("username", user), ("password", pw)):
            if "\x00" in v or len(v) > credreq_mod.MAX_SECRET_CHARS or (
                    k != "password" and re.search(r"[\x00-\x1f\x7f]", v)):
                raise ValueError(f"the {k} is too long or contains control characters")
        return {"username": user, "password": pw}

    @staticmethod
    def _web_pairs(pairs):
        """The Credentials tab's name/value rows -> the JSON object `asb store --keys` takes. Rows left wholly
        blank are skipped; repeats are kept so `_store_keys` refuses them with its own (value-free) text."""
        rows = []
        for k, v in pairs:
            k = k.strip() if isinstance(k, str) else ""
            v = v if isinstance(v, str) else ""
            if not k and not v:
                continue
            if not k:
                raise ValueError("each value needs a variable name")
            rows.append((k, v))
        if len(rows) < 2:
            raise ValueError("several named values need at least 2 pairs (for one value, choose Token)")
        return "{" + ",".join(json.dumps(k) + ":" + json.dumps(v) for k, v in rows) + "}"

    def _manage_guard(self, name, who, internal):
        """Shared preconditions of rename and delete -> a refusal dict, or None to go on. Called OUTSIDE
        `_cfg_lock` (and while `name` is reserved in `_cred_busy`) so `credential_bindings` never nests
        `_lock`, `plans._lock` or `_sess_lock` inside `_cfg_lock`."""
        def refused(reason, msg):
            self.log("credential_change_refused", reason=reason, **who)
            return {"status": "refused", "reason": reason, "message": msg}
        if backend_base.CAP_SET_META not in self.backend.capabilities:
            return refused("unsupported", "This vault backend cannot store metadata")
        sc = self.cfg["secrets"].get(name)
        if sc is None:
            return refused("conflict", "Credential no longer exists")
        if name in internal:
            return refused("internal", "This is the broker's own key and cannot be changed here")
        if sc.get("auto"):
            return refused("adopted", "This item has no broker metadata yet (it was adopted with defaults): "
                                      "open it and save once on the edit page first")
        bound = {k: v for k, v in self.credential_bindings(name).items() if v}
        if bound:
            what = ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in sorted(bound.items()))
            return refused("bound", f"Still in use by {what}. Revoke or finish those first.")
        return None

    def rename_credential(self, name, new_name, old_sha, user, keep_alias=False, peer=None, client_ip=None):
        """Change a credential's name (the `name` key of its metadata; the vault item is untouched).
        Refused while anything is bound to the old name, or the old name is in `plans.deny_secrets`
        (a renamed credential would silently stop matching that deny list). Returns
        {"status": renamed|refused|conflict|failed, "reason", "message"}."""
        if name not in self.cfg["secrets"]:
            raise ValueError("bad credential change")
        who = dict(secret=name, user=user, peer=peer, client_ip=client_ip)

        def refused(reason, msg, status="refused"):
            self.log("credential_change_refused", reason=reason, **who)
            return {"status": status, "reason": reason, "message": msg}
        if (not isinstance(new_name, str) or not _NAME_RE.match(new_name) or new_name in self.RESERVED_NAMES):
            return refused("invalid", "secret name must be 1-41 chars of a-z 0-9 _ - ")
        if new_name == name:
            return refused("invalid", "That is already its name")
        if self._plan_denied(name):
            return refused("denied_by_name", "plans.deny_secrets names this credential; "
                                             "change the config first, or the deny rule would stop matching")
        if not self._acquire_cred_manage(name):
            return refused("conflict", "Another change to this credential is already in progress", status="conflict")
        try:
            internal = self.internal_snapshot()
            # Pre-check outside _cfg_lock (and again inside _cfg_lock below so concurrent renames cannot race).
            own = (self.cfg["secrets"].get(name) or {}).get("aliases") or ()
            if (new_name in self.cfg["secrets"] or new_name in internal
                    or (self._alias_taken(new_name) and new_name not in own)):
                return refused("exists", "A credential with that name already exists")
            # Check bindings outside _cfg_lock while `name` is reserved in _cred_busy (prevents both
            # _cfg_lock <-> _lock/plans._lock/_sess_lock deadlocks and binding TOCTOU).
            guard = self._manage_guard(name, who, internal)
            if guard:
                return guard
            with self._cfg_lock:
                sc = self.cfg["secrets"].get(name)
                if sc is None:
                    return refused("conflict", "Changed in the vault since you opened it", status="conflict")
                own = sc.get("aliases") or ()
                if (new_name in self.cfg["secrets"] or new_name in internal
                        or (self._alias_taken(new_name) and new_name not in own)):
                    return refused("exists", "A credential with that name already exists")
                if sc.get("standing"):
                    return refused("bound", f"Still in use by {len(sc['standing'])} always. Revoke or finish those first.")
                try:
                    current = self.credential_stored_meta(name)
                except (OSError, ValueError, KeyError, BackendError):
                    return {"status": "failed", "reason": "vault_read", "message": "Could not read the vault"}
                if crededitor_mod.digest(current) != old_sha:
                    return refused("conflict", "Changed in the vault since you opened it", status="conflict")
                meta = {**current, "name": new_name}
                aliases = [a for a in current.get("aliases") or [] if a != new_name]
                if keep_alias:
                    aliases.append(name)
                if aliases:
                    meta["aliases"] = aliases
                else:
                    meta.pop("aliases", None)
                try:
                    got, _e = Broker._entry(sc["_item"], meta)
                except ValueError as e:
                    return refused("invalid", str(e)[:200])
                if got != new_name:
                    return refused("invalid", "That name cannot be used")
                try:
                    self.backend.set_meta(sc["_item"], meta)
                except (OSError, ValueError, KeyError, BackendError):
                    self.log("credential_change_failed", reason="vault_write", **who)
                    return {"status": "failed", "reason": "vault_write", "message": "Could not save the credential"}
                self._cfg_gen += 1
                self._guard_entry_hosts(new_name, _e)
                new_secrets = {k: v for k, v in self.cfg["secrets"].items() if k != name}
                new_secrets[new_name] = _e
                self.cfg["secrets"] = new_secrets
                self.cfg["aliases"], _ = aliases_mod.build_map(new_secrets)
        finally:
            self._release_cred_manage(name)
        self.oauth2_flows.drop_for(("credential", name))     # an open Sign in again of the old name
        self._refresh_if(0)
        self.log("credential_renamed", new_secret=new_name, alias_kept=bool(keep_alias), **who)
        return {"status": "renamed", "reason": "", "message": ""}

    def remove_alias(self, name, alias, old_sha, user, peer=None, client_ip=None):
        """Stop answering to one former name. Nothing widens, so no confirmation; audited by name.
        Returns {"status": ok|refused|conflict|failed, "reason", "message"}."""
        if name not in self.cfg["secrets"]:
            raise ValueError("bad credential change")
        who = dict(secret=name, user=user, peer=peer, client_ip=client_ip)

        def refused(reason, msg, status="refused"):
            self.log("credential_change_refused", reason=reason, **who)
            return {"status": status, "reason": reason, "message": msg}
        if backend_base.CAP_SET_META not in self.backend.capabilities:
            return refused("unsupported", "This vault backend cannot store metadata")
        with self._cfg_lock:
            if self.cfg["secrets"][name].get("auto"):
                return refused("adopted", "This item has no broker metadata yet: save it once on this page first")
            try:
                current = self.credential_stored_meta(name)
            except (OSError, ValueError, KeyError, BackendError):
                return {"status": "failed", "reason": "vault_read", "message": "Could not read the vault"}
            if crededitor_mod.digest(current) != old_sha:
                return refused("conflict", "Changed in the vault since you opened it", status="conflict")
            have = current.get("aliases") or []
            if not isinstance(alias, str) or alias not in have:
                return refused("unknown_alias", "That is not an alias of this credential")
            meta = {**current, "aliases": [a for a in have if a != alias]}
            if not meta["aliases"]:
                del meta["aliases"]
            item = self.cfg["secrets"][name]["_item"]
            _, new_entry = Broker._entry(item, meta)
            try:
                self.backend.set_meta(item, meta)
            except (OSError, ValueError, KeyError, BackendError):
                self.log("credential_change_failed", reason="vault_write", **who)
                return {"status": "failed", "reason": "vault_write", "message": "Could not save the credential"}
            self._cfg_gen += 1
            self._guard_entry_hosts(name, new_entry)
            new_secrets = {**self.cfg["secrets"], name: new_entry}
            self.cfg["secrets"] = new_secrets
            self.cfg["aliases"], _ = aliases_mod.build_map(new_secrets)
        self._refresh_if(0)
        self.log("credential_alias_removed", alias=alias, **who)
        return {"status": "ok", "reason": "", "message": ""}

    def delete_credential(self, name, typed, user, peer=None, client_ip=None):
        """Delete a credential's vault item (its value goes with it). The human must type the name.
        Refused for the broker's own key, an adopted item (it may be a login the human keeps for other
        reasons) and while anything is bound to the name. Returns {"status": deleted|refused|failed,
        "reason", "message"}."""
        if name not in self.cfg["secrets"]:
            raise ValueError("bad credential change")
        who = dict(secret=name, user=user, peer=peer, client_ip=client_ip)
        if typed != name:
            self.log("credential_change_refused", reason="confirm", **who)
            return {"status": "refused", "reason": "confirm", "message": "Type the credential's name to confirm"}
        if not self._acquire_cred_manage(name):
            self.log("credential_change_refused", reason="conflict", **who)
            return {"status": "refused", "reason": "conflict",
                    "message": "Another change to this credential is already in progress"}
        try:
            internal = self.internal_snapshot()
            guard = self._manage_guard(name, who, internal)
            if guard:
                return guard
            with self._cfg_lock:
                sc = self.cfg["secrets"].get(name)
                if sc is None:
                    self.log("credential_change_refused", reason="conflict", **who)
                    return {"status": "refused", "reason": "conflict", "message": "Credential no longer exists"}
                if sc.get("standing"):
                    self.log("credential_change_refused", reason="bound", **who)
                    return {"status": "refused", "reason": "bound",
                            "message": f"Still in use by {len(sc['standing'])} always. Revoke or finish those first."}
                item = sc["_item"]
                try:
                    self.backend.delete(item)
                except (OSError, ValueError, KeyError, BackendError):
                    self.log("credential_change_failed", reason="vault_write", **who)
                    return {"status": "failed", "reason": "vault_write", "message": "Could not delete the credential"}
                self._cfg_gen += 1
                new_secrets = {k: v for k, v in self.cfg["secrets"].items() if k != name}
                self.cfg["secrets"] = new_secrets
                self.cfg["aliases"], _ = aliases_mod.build_map(new_secrets)
        finally:
            self._release_cred_manage(name)
        self.oauth2_flows.drop_for(("credential", name))     # an open Sign in again, and its entered secret
        self._refresh_if(0)
        self.log("credential_deleted", **who)
        return {"status": "deleted", "reason": "", "message": ""}

    # -- discovery (no approval, no push, no values) ----------------------
    def available(self, host=None):
        """Secrets usable for `host` in http mode. Names and placeholder
        variable names only; this never sends a notification or reads a value.
        Serves the cached catalog and refreshes it in the background."""
        if self._catalog_at == 0.0:
            self._refresh_if(0, wait=True)   # first load still running: wait for it
        elif time.time() - self._catalog_at > self.CATALOG_BG_TTL:
            threading.Thread(target=self._refresh_if, args=(self.CATALOG_BG_TTL, False),
                             daemon=True).start()
        out = []
        internal = self._internal_secrets()[0]
        for name, sc in sorted(self.cfg["secrets"].items()):
            if name in internal:
                continue                    # the broker's own summary key is never offered
            hosts = sc.get("allowed_hosts") or []
            if host is None or host in destguard.host_parts(hosts):
                # Deliberately no approval policy or sensitivity here: whether a
                # credential prompts must not influence which one an agent picks.
                if sc.get("ssh"):
                    # not usable as a {{VAR}}: only `asb ssh-agent` signs with it
                    out.append({"name": name, "vars": [], "allowed_hosts": hosts,
                                "ssh_public_key": sc["ssh_public_key"]})
                    continue
                out.append({"name": name, "vars": sorted(sc["vars"]), "allowed_hosts": hosts})
        return out

    # -- request lifecycle ------------------------------------------------
    # modes whose names are existing credentials: a former name (alias) is accepted there. store and credential
    # requests name a credential to create or replace and see an alias as an existing name (see _validate_store)
    _ALIAS_MODES = ("http", "env", "ssh_sign", "session", "exec")

    def _resolve_request_names(self, mode, names, source, peer, client):
        """(canonical names, {alias: canonical}); each alias used is audited (both names)."""
        if mode not in self._ALIAS_MODES:
            return names, {}
        names, used = self.resolve_names(names)
        for alias, canon in used.items():
            self.log("alias_used", alias=alias, secret=canon, mode=mode, source=source, peer=peer,
                     **self._client_fields(client))
        return names, used

    def sudo_ticket(self, client):
        """A single-use ticket for `client` (the agent's own) to hand to the root helper, so the helper's sudo
        request is also shown in this client's audit view. It grants nothing else: it cannot make, see or decide
        a request by itself. PermissionError when sudo requests are off."""
        if not self.sudo_cfg["enabled"]:
            raise PermissionError("sudo requests are disabled")
        c = client
        ticket, now = secrets.token_urlsafe(24), time.time()
        with self._lock:
            for t in [t for t, v in self._sudo_tickets.items() if v["expires"] <= now]:
                del self._sudo_tickets[t]
            while len(self._sudo_tickets) >= sudo_mod.MAX_TICKETS:
                del self._sudo_tickets[next(iter(self._sudo_tickets))]     # the oldest
            self._sudo_tickets[ticket] = {"client": {"id": c["id"], "name": c["name"]},
                                          "expires": now + sudo_mod.TICKET_TTL_S}
        return {"ticket": ticket, "expires_in": sudo_mod.TICKET_TTL_S}

    def _sudo_ticket_claim(self, ticket):
        """The client a sudo ticket names ({"id", "name"}), spending it; None for no, an unknown, a malformed or
        an expired ticket (the request goes on without a watcher: a ticket never decides anything)."""
        if not (isinstance(ticket, str) and sudo_mod.TICKET_RE.fullmatch(ticket)):
            return None
        with self._lock:
            v = self._sudo_tickets.pop(ticket, None)
        if v is None or v["expires"] <= time.time() or not self.clients.is_active(v["client"]["id"]):
            return None
        return v["client"]

    def create(self, mode, names, spec, source, peer=None, client=None, socket_peer=None):
        """`peer` is the effective client address (`effective_addr`); `socket_peer` the real socket peer, given
        when they differ only in that `peer` was read from X-Forwarded-For through a trusted proxy."""
        proxy_peer = socket_peer if socket_peer and peer and socket_peer != peer else None
        names, aliased = self._resolve_request_names(mode, names, source, peer, client)
        watcher = (self._sudo_ticket_claim(spec.pop("ticket", None))
                   if mode == "sudo" and isinstance(spec, dict) else None)
        watch = {"for_client_id": watcher["id"]} if watcher else {}
        if mode == "http" and "plan" in spec:       # a plan call: matched, released or refused; never a prompt
            return self._plan_call(names, spec, source, peer, client)
        if mode == "http" and isinstance(spec, dict) and spec.get("session") is not None:
            return self._session_call(names, spec, source, peer, client)
        try:
            # Pre-refresh membership test: it only decides HOW to refresh (a name that is unknown or
            # internal forces a reload, so both cost the same). It is never used for a decision.
            pre = self._internal_secrets()[0]
            self._refresh_if(0 if (mode not in ("store", "credential")
                                   and any(n not in self.cfg["secrets"] or n in pre for n in names))
                             else self.CATALOG_TTL)
            if not aliased and mode in self._ALIAS_MODES and names and not all(n in self.cfg["secrets"] for n in names):
                names, aliased = self._resolve_request_names(mode, names, source, peer, client)   # the refresh may add one
            secrets_cfg = self.cfg["secrets"]
            internal = self.internal_snapshot()     # ONE snapshot, taken after the refresh, for every check below
            if mode == "env":
                spec["scripts"] = scripts_mod.validate(spec.get("scripts"))
                spec["cwd"] = scripts_mod.validate_cwd(spec.get("cwd"))
            elif spec.get("scripts") is not None:
                raise ValueError("scripts are only allowed for env requests")
            if mode == "guidance":
                self._validate_proposal(names, spec)
            elif mode == "rules":
                self._validate_rules_proposal(names, spec)
            elif mode == "store":
                self._validate_store(names, spec, client)
                self._deny_internal(mode, names, spec, source, peer, client)    # defaults are filled in now
            elif mode == "credential":
                self._validate_credential(names, spec)
                self._deny_internal(mode, names, spec, source, peer, client)
            elif mode == "session":
                if not names or any(n not in secrets_cfg or n in internal for n in names):
                    self._refresh_if(0)
                self._validate_session(names, spec, client)
            elif mode == "sudo":
                if names:
                    raise ValueError("a sudo request names no credential")
                sudo_mod.check_allowed(self.sudo_cfg, client)
                sudo_mod.validate(spec)
            elif mode == "exec":
                exec_mod.check_allowed(self.exec_cfg, client)   # before anything about the names is revealed
                exec_mod.validate(spec, self.exec_cfg)
                self._validate_exec(names, spec, secrets_cfg, internal)
                self._exec_intake_state(names, spec)
            else:
                if not names or any(n not in secrets_cfg or n in internal for n in names):
                    if not self._backend_ok:
                        # the catalog could not be (re)loaded: do not blame the agent's spelling
                        raise ValueError("unknown secret name, but the credential backend is not "
                                         "healthy (the catalog may be empty or stale): ask the "
                                         "operator to check `asb status` and the store key")
                    raise ValueError("unknown secret name")
                if mode == "ssh_sign":
                    self._validate_ssh_sign(names, spec)
                elif any(secrets_cfg[n].get("ssh") for n in names):
                    raise PermissionError("an ssh key can only be used to sign (asb ssh-agent), "
                                          "never released or placed in a request")
                seen = {}
                for n in dict.fromkeys(names):
                    for var in secrets_cfg[n]["vars"]:
                        if seen.setdefault(var, n) != n:
                            raise ValueError(f"{seen[var]} and {n} both define {var}; request them separately")
                if mode == "http":
                    self._validate_http(names, spec)
                    if spec.get("store_as") is not None:
                        self._validate_store_as(spec)
        except SshRefused as e:
            self.log("ssh_sign_refused", reason=e.reason, names=names, source=source, peer=peer,
                     **self._client_fields(client), **e.fields)
            raise
        except (ValueError, PermissionError) as e:
            hit = None if isinstance(e, _InternalRefused) else self._internal_hit(
                proposals_mod.names_of(spec.get("entries")) if mode == "guidance" and isinstance(spec, dict)
                else names)
            if hit is not None:
                self._log_internal_refusal(hit, mode, source, peer, client)
            self.log("rejected", reason=httpcheck.clip(e), names=names, mode=mode, source=source, peer=peer,
                     **self._client_fields(client), **watch,
                     url=spec.get("url") if isinstance(spec, dict) and mode == "http" else None)
            raise
        with self._lock:
            self._expire_locked()
            err = None
            # Revocation sets the client's state before it sweeps the pending requests under this
            # same lock, so a request is either refused here or already pending when swept.
            if not self.clients.is_active(client["id"]):
                err = ("this client is disabled" if (self.clients.get(client["id"])
                                                      or {}).get("state") == "disabled" else "this client has been revoked")
            elif self._is_cred_busy(names):
                err = "this credential is being modified; try again"
            elif mode == "guidance":
                # proposals have their own small cap and never count against (or get
                # blocked by) the cap and deny cooldown of real credential requests
                if sum(r.status == "pending" and r.mode == "guidance"
                       for r in self._by_id.values()) >= proposals_mod.MAX_PENDING:
                    err = "too many pending guidance proposals"
                ttl = self.proposals_cfg["ttl_s"]
            elif mode == "rules":
                cid_ = client["id"]
                if sum(r.status == "pending" and r.mode == "rules"
                       for r in self._by_id.values()) >= rulesprop_mod.MAX_PENDING:
                    err = "too many pending rule proposals"
                elif time.time() - self._rules_denied_at.get(cid_, 0) < rulesprop_mod.DENY_COOLDOWN_S:
                    err = "your last rule proposal was denied; do not propose again without asking the human"
                ttl = self.proposals_cfg["ttl_s"]
            else:
                if sum(r.status == "pending" and r.mode not in ("guidance", "rules", "plan")
                       for r in self._by_id.values()) >= MAX_PENDING:
                    err = "too many pending requests"
                if mode == "session":
                    cid_ = client["id"]
                    kind = spec.get("kind") or "http"
                    mine, total = self.session_counts(cid_, kind)       # each kind against its own cap
                    pend = [r for r in self._by_id.values()
                            if r.status == "pending" and r.mode == "session" and r.client["id"] == cid_]
                    waiting = sum((r.spec.get("kind") or "http") == kind for r in pend)
                    cap = (self.ws_cfg if kind == "ws" else self.sessions_cfg)["max_per_client"]
                    if len(pend) >= sessions_mod.MAX_PENDING_PER_CLIENT:
                        err = "too many pending session requests"
                    elif mine + waiting >= cap or total >= sessions_mod.MAX_TOTAL:
                        err = "too many open sessions"
                if mode == "sudo":
                    cid_ = client["id"]
                    if sum(r.status == "pending" and r.mode == "sudo" and r.client["id"] == cid_
                           for r in self._by_id.values()) >= self.sudo_cfg["max_pending_per_client"]:
                        err = "too many pending sudo requests"
                if mode == "exec":
                    cid_ = client["id"]
                    # a rule-approved request is never `pending`: count it until it has finished running
                    if sum(r.status in ("pending", "deciding") and r.mode == "exec" and r.client["id"] == cid_
                           for r in self._by_id.values()) >= self.exec_cfg["max_pending_per_client"]:
                        err = "too many pending remote command requests"
                if mode == "credential":
                    open_cr = [r for r in self._by_id.values() if r.status == "pending" and r.mode == "credential"]
                    if len(open_cr) >= credreq_mod.MAX_PENDING:
                        err = "too many pending credential requests"
                    elif any(names[0] in r.names for r in open_cr):
                        err = f"a request for {names[0]} is already waiting for the human"
                now = time.time()
                for n in names:
                    if now - self._denied_at.get(n, 0) < DENY_COOLDOWN:
                        err = f"{n} was denied recently; try again later"
                ttl = (self.credreq_cfg["ttl_s"] if mode == "credential" else
                       self.sudo_cfg["ttl_s"] if mode == "sudo" else
                       self.exec_cfg["ttl_s"] if mode == "exec" else self.cfg.get("ttl_seconds", 120))
            if err is None:
                req = Request(mode, names, spec, source, ttl, peer, client)
                req.proxy_peer = proxy_peer
                req.aliases_used = aliased
                req.watcher = watcher
                # these go straight to a human; every other mode is rated (and may be released) first
                req.routing = mode not in ("sudo", "guidance", "rules", "credential", "session")
                self._by_id[req.id] = req
                self._by_nonce[req.nonce] = req
        if err:
            self.log("rejected", reason=err, names=names, mode=mode, source=source, peer=peer,
                     **self._client_fields(client), **watch)
            raise PermissionError(err)
        self.audit("requested", req)
        self._retain_details(req)
        if mode == "sudo":
            return self._sudo_pending(req)      # no vault, no model, no policy: a human decides
        # unlock while the human is reaching to approve (a backend that cannot
        # or should not do this does not declare "warm")
        self.warm_backend()
        if mode == "exec":
            return self._exec_probe_start(req)          # pending at once, whatever the host does; the check runs in the background
        if mode == "guidance":
            return self._propose(req)
        if mode == "rules":
            return self._propose_rules(req)
        if mode == "credential":
            return self._credential_pending(req)
        if mode == "session":
            return self._session_pending(req)
        return self._assess_and_route(req)

    def _enqueue_request(self, mode, names, spec, source, ttl, peer, client, *, setup=None):
        """Register a request that a broker component built itself (a held WebSocket message): the same client check
        and pending cap as `create`, nothing else. Raises PermissionError with the fixed text. When `setup` is given
        it runs on the new Request before it is published in `_by_id`/`_by_nonce` (and `routing` starts True until
        `_push` exposes it)."""
        with self._lock:
            self._expire_locked()
            err = None
            if not self.clients.is_active(client["id"]):
                err = "this client has been revoked"
            elif self._is_cred_busy(names):
                err = "this credential is being modified; try again"
            elif sum(r.status == "pending" and r.mode not in ("guidance", "plan")
                     for r in self._by_id.values()) >= MAX_PENDING:
                err = "too many pending requests"
            if err is None:
                req = Request(mode, names, spec, source, ttl, peer, client)
                if setup is not None:
                    req.routing = True
                    setup(req)
                self._by_id[req.id] = req
                self._by_nonce[req.nonce] = req
        if err:
            self.log("rejected", reason=err, names=names, mode=mode, source=source, peer=peer,
                     **self._client_fields(client))
            raise PermissionError(err)
        return req

    def _assess_and_route(self, req):
        """Rate a request, then let a rule, a policy or a standing approval release it, or ask the human. The rest of
        create(), also what a pinned remote command continues with once its host key has been checked."""
        mode, names, spec = req.mode, req.names, req.spec
        if req.status != "pending":     # denied, expired or revoked while it waited (a remote command waits for its host check)
            return req
        # ssh_sign never reaches a model, so it carries no guidance either
        notes = {} if mode == "ssh_sign" else guidance_mod.for_names(self.cfg["secrets"], names)
        if mode == "exec":
            a = self._exec_assess(req, notes)
        else:
            a = risk_mod.assess(mode, names, spec, self.summarizer, guidance=notes or None)
        req.summary, req.risk = a["summary"], {k: a[k] for k in ("level", "model", "reasons")}
        req.summary_model = a.get("summary_model") if a.get("summary_source") != "deterministic" else None
        req.summary_source = a.get("summary_source")
        req.summary_reason, req.summary_rule = a.get("summary_reason"), a.get("summary_rule")
        req.summary_pending = bool(a.get("summary_pending"))
        if not req.summary_pending:
            self._count_description(req)
        self.audit("assessed", req, model=a["model"], reasons=a["reasons"],
                   summary_source=a.get("summary_source"), summary_reason=a.get("summary_reason"),
                   summary_rule=a.get("summary_rule"))
        # late answers (display only): never read by the decision below, which is taken now
        if a.get("summary_late") is not None:
            a["summary_late"].add_done_callback(lambda f, r=req: self._description_arrived(r, f))
        if a.get("rating_late") is not None:
            req._rating_late = a["rating_late"]      # YOLO mode waits for it (yolo.py)
            a["rating_late"].add_done_callback(lambda f, r=req: self._rating_arrived(r, f))
        cid = req.client["id"]
        ask_key = self._ssh_ask(req)
        never = self.client_never_auto(cid) or ask_key      # an `ask` key: a human, whatever any rule, grant or policy says
        mint = mode == "http" and bool(spec.get("store_as"))  # creates a credential: a human, whatever any rule says
        never = never or mint
        if not never and self._ssh_rule_claim(req):   # standing per-host rule: explicit policy, any risk limit
            return req
        if not never and self._rule_claim(req):   # `auto_approve` rule in the config: same standing, any risk
            return req
        auto = self._auto_allowed(mode, names, spec, cid)
        if never and auto:
            self.audit("escalated", req, auto_max="none",
                       reason=("this key is set to ask for every ssh signature" if ask_key
                               else "the call stores a new credential (--store-as)" if mint
                               else "this client is set to never auto-approve"))
            auto = False
        auto_max = self.auto_max_for(cid)
        if auto and self._script_not_visible(mode, spec):
            self.audit("escalated", req, auto_max=auto_max, reason="script_not_visible")
            auto = False
        elif auto and not risk_mod.auto_ok(a["level"], auto_max):
            why = ("auto-approve is off (risk.auto_approve_max none)" if auto_max == "none" else
                   f"risk {a['level']} is above auto_approve_max {auto_max}")
            self.audit("escalated", req, auto_max=auto_max, reason=f"{why}; policy allow overridden")
            auto = False
        if auto:
            if mode == "store":
                req.approver = "policy:auto-create"
            with self._lock:                # no longer pending: a human cannot decide it while it is released
                if req.status != "pending":
                    return req
                req.status = "deciding"
            self._release_by_policy(req, auto_max=auto_max)
            return req
        if not never and self._standing_claim(req):   # Always (auto_approve_max or its own max_risk), then timed
            return req
        try:
            self._push(req)
        except Exception as e:  # noqa: BLE001 -- a request must always settle; the notify error text is never kept
            self._fail_notify(req, e)
        return req

    def _rule_claim(self, req):
        """Approve `req` from a matching `auto_approve` rule: one in the broker's configuration (see
        autorules.py), or, for a request naming a single credential, one kept in that credential's vault
        metadata and managed on the credential's Policies page. Config rules are tried first. Called from create() after the
        assessment, beside the standing SSH rules. Returns True when the request was finished here."""
        stored = []
        if len(req.names) == 1:
            stored = (self.cfg["secrets"].get(req.names[0]) or {}).get("auto_rules") or []
        now = time.time()
        rule = autorules_mod.find(self.auto_rules + stored, req.mode, req.names, req.spec, req.client, now)
        if rule is None:
            return False
        with self._lock:                # a human decision and a rule never both act
            if req.status != "pending":
                return False
            req.status = "deciding"
        if rule["source"] == "ui":
            self.audit("auto_rule_used", req, source="ui", rule_id=rule["id"], rule_name=rule["name"])
            self.auto_rule_usage.record(req.names[0], rule["id"], now)
            extra = dict(decision_source="ui_rule", rule_name=rule["name"])
        else:
            self.audit("auto_rule_used", req, source="config", rule_name=rule["name"])
            extra = dict(decision_source="config_rule", rule_name=rule["name"])
        self._release_by_policy(req, **extra)
        return True

    def details_view(self, req):
        """The masked headers/body view of an http request, built once from the spec that
        will be executed (None when the feature is off or the request has no http spec)."""
        if not self.details_cfg["enabled"] or req.mode != "http":
            return None
        if not hasattr(req, "_details_view"):
            req._details_view = details_mod.build_view(req.spec, self.details_cfg["max_body_bytes"])
        return req._details_view

    def _retain_details(self, req):
        """Keep what the approver saw for the history pop-over (separate small store,
        never the audit log). Masking happened when the view was built."""
        if self.details is None:
            return
        try:
            if req.mode == "http":
                rec = self.details_view(req)
            elif req.mode == "env" and req.spec.get("scripts"):
                rec = {"scripts": details_mod.scripts_view(req.spec["scripts"],
                                                           self.details_cfg["max_script_bytes"])}
            elif req.mode == "exec":
                rec = {"exec": exec_mod.details_record(req.spec)}
            elif req.mode == "sudo":
                rec = {"sudo": sudo_mod.details_record(req.spec)}     # the full command (the audit log clips it)
            else:
                return
            self.details.put(req.id, rec)
        except Exception as e:  # noqa: BLE001 -- retention must never break a request
            self.log("request_details_store_error", op="retain", error=type(e).__name__)

    def _retain_exec_result(self, req, result):
        """Add the (masked, clipped) output of a remote command to what the history pop-over keeps for it."""
        if self.details is None:
            return
        try:
            rec, _ = self.details.get(req.id)
            rec = rec if isinstance(rec, dict) and "exec" in rec else {"exec": exec_mod.details_record(req.spec)}
            rec["exec"]["result"] = exec_mod.result_record(result, self.details_cfg["max_script_bytes"] * 2)
            self.details.put(req.id, rec)
        except Exception as e:  # noqa: BLE001 -- retention must never break a request
            self.log("request_details_store_error", op="retain", error=type(e).__name__)

    def _validate_proposal(self, names, spec):
        """Validate an agent's guidance proposal and rewrite `spec` as the entries to
        review, each with the length and hash of the proposed text and the hash of the
        guidance that is current now (for the stale check). `names` is replaced by the
        validated entry names."""
        if not self.proposals_cfg["enabled"]:
            raise PermissionError("guidance proposals are disabled")
        internal = self._internal_secrets()[0]
        known = {n: v for n, v in self.cfg["secrets"].items() if n not in internal}
        ents = proposals_mod.validate_entries(spec.get("entries"), known)
        spec.clear()
        spec["entries"] = [
            {"name": e["name"], "text": e["text"], "length": len(e["text"]),
             "sha": guidance_mod.digest(e["text"]) or "",
             "base": guidance_mod.digest(self.cfg["secrets"][e["name"]].get("guidance") or "") or ""}
            for e in ents]
        names[:] = [e["name"] for e in ents]

    def _propose(self, req):
        """Hand a validated proposal to the human. High by code with no model call (the
        text is never sent anywhere), never auto-approved, notified by names only with no
        action buttons: only the dashboard or the approval link can decide it."""
        a = risk_mod.assess("guidance", req.names, {}, None)
        req.risk = {k: a[k] for k in ("level", "model", "reasons")}
        self.audit("assessed", req, model=None, reasons=a["reasons"], summary_source=None,
                   summary_reason=None)
        ents = req.spec["entries"]
        self.audit("guidance_proposed", req, count=len(ents), ttl_s=self.proposals_cfg["ttl_s"],
                   entry_names=[e["name"] for e in ents], entry_lengths=[e["length"] for e in ents],
                   entry_sha256=[e["sha"] for e in ents])
        try:
            self._push(req)
        except Exception as e:  # noqa: BLE001 -- a request must always settle; the notify error text is never kept
            self._fail_notify(req, e)
        return req

    def _apply_proposal(self, req, who):
        """Apply ONLY the entries the approver ticked, each through the robust path (see
        _apply_guidance_entry: vault first, then the live catalog, one guidance_changed event
        per entry; writes serialized and spaced, transient errors retried). A failing entry is
        reported and the others still apply. Returns the names-only result for the agent; the
        failure classes stay on the request for the approver, and the text of the failed
        entries is kept in memory for a retry (see retry_proposal)."""
        items = [(e["name"], e["text"]) for i, e in enumerate(req.spec["entries"]) if i in (req.apply or ())]
        denied = [e["name"] for i, e in enumerate(req.spec["entries"]) if i not in (req.apply or ())]
        bases = ({e["name"]: e["base"] for e in req.spec["entries"]} if req.guidance_base_check else None)
        applied, failed, classes = self._apply_entries(req.id, items, who, "proposal",
                                                       req_client=req.client["id"], bases=bases)
        req.gclasses = classes
        # A `stale` entry (approved in the app over a current text that changed before the write) is never retried:
        # a retry has no base to check, so it would write over text nobody compared it with. It needs a new proposal.
        retryable = [n for n in failed if classes.get(n) != "stale"]
        if retryable:
            texts = dict(items)
            with self._gretry_lock:
                self._gretry[req.id] = {"texts": {n: texts[n] for n in retryable}, "running": False,
                                        "until": time.time() + self.proposals_cfg["ttl_s"], "req": req}
        return {"applied": applied, "denied": denied, "failed": failed}

    def _proposal_settled(self, req, status):
        """A proposal ended (any way): forget the text and record the outcome (counts
        and names, never text). Call once; the caller holds no lock needed here."""
        for ent in req.spec.get("entries") or ():
            ent["text"] = None
        res = req.result or {"applied": [], "denied": [], "failed": []}
        self.audit("guidance_proposal_result", req, status=status,
                   applied=len(res["applied"]), denied=len(res["denied"]), failed=len(res["failed"]),
                   applied_names=res["applied"], denied_names=res["denied"], failed_names=res["failed"],
                   failed_classes=[req.gclasses.get(n, "other") for n in res["failed"]])

    # -- policy proposals: rules, exec.readonly entries and guidance (see rulesprop.py) -------------
    def exec_readonly_entries(self):
        """The `exec.readonly` list the classifier uses: the configuration's plus the stored entries."""
        return sorted(set(self.exec_cfg["readonly"]) | set(self.readonly_store.entries()))

    def remove_exec_readonly(self, entry, user, peer=None, client_ip=None):
        """The Policies page's Remove on a stored read-only entry. Returns "removed", "missing" or "failed"."""
        try:
            done = self.readonly_store.remove(entry)
        except OSError as e:
            self.log("exec_readonly_change_failed", op="remove", error=type(e).__name__, user=user)
            return "failed"
        if not done:
            return "missing"
        self.log("exec_readonly_removed", entry=entry, user=user, peer=peer, client_ip=client_ip, channel="policies")
        return "removed"

    def _validate_rules_proposal(self, names, spec):
        """Validate an agent's policy proposal and rewrite `spec` as the entries to review (see
        rulesprop.validate). `names` becomes the credentials it touches."""
        if not self.proposals_cfg["enabled"]:
            raise PermissionError("proposals are disabled")
        internal = self._internal_secrets()[0]
        ents, touched = rulesprop_mod.validate(spec.get("proposal"), self.cfg["secrets"], internal,
                                               self.clients.is_active)
        note = rulesprop_mod._note((spec.get("proposal") or {}).get("note"), "note")
        spec.clear()
        spec.update(entries=ents, note=note)
        names[:] = touched

    def _propose_rules(self, req):
        """Hand a validated policy proposal to the human: high by code with no model call, never auto-approved,
        notified by counts only with no action buttons (only the dashboard or the approval link decides it)."""
        a = risk_mod.assess("rules", req.names, {}, None)
        req.risk = {k: a[k] for k in ("level", "model", "reasons")}
        self.audit("assessed", req, model=None, reasons=a["reasons"], summary_source=None, summary_reason=None)
        ents = req.spec["entries"]
        c = rulesprop_mod.counts(ents)
        self.audit("rules_proposed", req, count=len(ents), ttl_s=self.proposals_cfg["ttl_s"],
                   rule_count=c["rule"], readonly_count=c["readonly"], guidance_count=c["guidance"],
                   entry_names=[e["label"] for e in ents])
        try:
            self._push(req)
        except Exception as e:  # noqa: BLE001 -- a request must always settle; the notify error text is never kept
            self._fail_notify(req, e)
        return req

    def _apply_rules_proposal(self, req, who):
        """Apply ONLY the ticked entries: guidance through the guidance path, read-only entries into the stored
        list, rules into each credential's stored auto_rules (one vault write per credential, each rule parsed by
        the same validator as the Policies page). An entry that fails is reported; the others still apply.
        Returns {"applied", "denied", "failed"} as entry labels."""
        ents, sel = req.spec["entries"], req.apply or frozenset()
        override = getattr(req, "rules_expiry", None)
        exp = lambda e: rulesprop_mod.shorter(e["expiry"], override) if override else e["expiry"]  # noqa: E731
        days = lambda e: sshrules_mod.expiry_days(exp(e))  # noqa: E731
        applied, failed, classes = [], [], {}
        denied = [e["label"] for i, e in enumerate(ents) if i not in sel]
        chosen = [e for i, e in enumerate(ents) if i in sel]
        actor = who["approver"]
        req_client = req.client["id"]
        extra = dict(user=actor, peer=who.get("approver_peer"), client_ip=who.get("approver_ip"),
                     channel="proposal", proposal=req.id)

        def fail(e, cls):
            failed.append(e["label"])
            classes[e["label"]] = cls
        for e in (x for x in chosen if x["kind"] == "guidance"):
            try:
                ok, cls = self._apply_guidance_entry(e["name"], e["text"], actor, who.get("approver_peer"),
                                                     who.get("approver_ip"), "rules_proposal", req.id,
                                                     req_client=req_client,
                                                     base=e["base"] if req.guidance_base_check else None)
            except Exception as ex:  # noqa: BLE001 -- one entry never stops the others
                ok, cls = False, proposals_mod.classify(ex)
            if ok:
                applied.append(e["label"])
            else:
                fail(e, cls)
        ro = [x for x in chosen if x["kind"] == "readonly"]
        for d in sorted({days(x) or 0 for x in ro}):
            group = [x for x in ro if (days(x) or 0) == d]
            if not self.clients.is_active(req_client):
                for x in group:
                    fail(x, "revoked")
                continue
            try:
                self.readonly_store.add([x["entry"] for x in group], actor, d or None, req.id,
                                        check=lambda c=req_client: self.clients.is_active(c))
            except PermissionError:
                for x in group:
                    fail(x, "revoked")
                continue
            except ValueError:
                for x in group:
                    fail(x, "cap")
                continue
            except OSError:
                for x in group:
                    fail(x, "other")
                continue
            for x in group:
                applied.append(x["label"])
                self.log("exec_readonly_added", entry=x["entry"], expires_days=d or None, **extra)
        by_cred = {}
        for x in (x for x in chosen if x["kind"] == "rule"):
            by_cred.setdefault(x["cred"], []).append(x)
        now = time.time()
        for cred, group in sorted(by_cred.items()):
            sc = self.cfg["secrets"].get(cred)
            if sc is None or "set_meta" not in self.backend.capabilities:
                for x in group:
                    fail(x, "backend" if sc is not None else "invalid")
                continue
            created, refused = self._apply_rule_group(cred, group, days, actor, now, extra, req_client=req_client)
            for x, cls in refused:
                fail(x, cls)
            for x, rule in created:
                applied.append(x["label"])
                self.log("auto_rule_created", credential=cred, rule_id=rule["id"], rule_name=rule["name"],
                         rule_mode=rule["mode"], rule_client=",".join(sorted(rule["clients"])) or clients_mod.ANY,
                         expires_at=rule["expires_at"], created_by=actor, approver_peer=who.get("approver_peer"),
                         approver_ip=who.get("approver_ip"), channel="proposal", proposal=req.id,
                         **({"rule_host": rule["host"]} if rule["mode"] == "http" else {}))
        req.gclasses = classes
        order = {e["label"]: i for i, e in enumerate(ents)}
        return {"applied": sorted(applied, key=order.get), "denied": denied, "failed": sorted(failed, key=order.get)}

    def _rule_group_attempt(self, cred, group, days, actor, now, req_client=None):
        """One try at writing `group` into the credential's stored auto_rules, under _cfg_lock. Duplicate names,
        the cap and each rule's validity are checked afresh on every try. -> (created, refused, error class or
        None): created is [(entry, rule)] once the write succeeded, refused is [(entry, class)]."""
        refused = []
        with self._cfg_lock:
            if req_client is not None and not self.clients.is_active(req_client):
                return [], [(x, "revoked") for x in group], None
            sc = self.cfg["secrets"].get(cred)
            if sc is None:
                return [], [(x, "invalid") for x in group], None
            existing = list(sc.get("auto_rules") or [])
            taken = {r["id"] for r in existing}
            names = {r["name"].lower() for r in existing}
            new = []
            for x in group:
                if x["name"].lower() in names:
                    refused.append((x, "duplicate_name"))
                    continue
                if len(existing) + len(new) >= autorules_mod.MAX_STORED:
                    refused.append((x, "cap"))
                    continue
                rid = secrets.token_hex(4)
                while rid in taken:
                    rid = secrets.token_hex(4)
                taken.add(rid)
                d = days(x)
                raw = {**x["raw"], "id": rid, "by": str(actor)[:120] or "unknown", "at": sshrules_mod.iso(now),
                       "expires_at": sshrules_mod.iso(now + d * 86400) if d else None}
                try:
                    [rule] = autorules_mod.parse_stored([raw], cred, ssh=bool(sc.get("ssh")))
                except ValueError:
                    refused.append((x, "invalid"))
                    continue
                if rulesprop_mod.session_hosts_problem(rule, sc):     # the credential's hosts may have changed
                    refused.append((x, "invalid"))
                    continue
                if not all(self.clients.is_active(c) for c in rule["clients"]):
                    refused.append((x, "invalid"))
                    continue
                names.add(x["name"].lower())
                new.append((x, rule))
            if not new:
                return [], refused, None
            try:
                self._persist_auto_rules(cred, existing + [r for _, r in new], actor)
            except (OSError, ValueError, KeyError, BackendError) as ex:
                cls = proposals_mod.classify(ex)
                return [], refused + [(x, cls) for x, _ in new], cls
            return new, refused, None

    def _apply_rule_group(self, cred, group, days, actor, now, extra, req_client=None):
        """Write one credential's ticked rules (one vault write). Like guidance entries, the write is serialized
        across proposals with a minimum spacing, and a transient error (rate limit, backend unavailable,
        conflict) is retried with backoff and jitter, never holding the cfg or decision lock while waiting.
        -> (created [(entry, rule)], refused [(entry, class)])."""
        delays = proposals_mod.RETRY_DELAYS
        for attempt in range(len(delays) + 1):
            with self._gwrite_lock:
                self._space_write()
                try:
                    created, refused, cls = self._rule_group_attempt(cred, group, days, actor, now,
                                                                     req_client=req_client)
                finally:
                    self._gwrite_last = self._mono()
            if cls is None:
                return created, refused
            if cls not in proposals_mod.TRANSIENT or attempt == len(delays):
                self.log("auto_rule_change_failed", op="create", credential=cred, error_class=cls,
                         attempts=attempt + 1, **extra)
                return created, refused
            j = proposals_mod.RETRY_JITTER
            delay = delays[attempt] * (1 + self._jitter(-j, j))
            self.log("auto_rule_change_retry", op="create", credential=cred, error_class=cls, attempt=attempt + 1,
                     delay_s=round(delay, 1), proposal=extra.get("proposal"))
            self._sleep(delay)
        return [], [(x, "other") for x in group]       # not reached

    def _rules_settled(self, req, status):
        """A policy proposal ended (any way): drop the content and record the outcome (labels and counts)."""
        res = req.result or {"applied": [], "denied": [], "failed": []}
        for ent in req.spec.get("entries") or ():
            if ent["kind"] == "guidance":
                ent["text"] = None
        self.audit("rules_proposal_result", req, status=status,
                   applied=len(res["applied"]), denied=len(res["denied"]), failed=len(res["failed"]),
                   applied_names=res["applied"], denied_names=res["denied"], failed_names=res["failed"],
                   failed_classes=[req.gclasses.get(n, "other") for n in res["failed"]],
                   rules_expiry=getattr(req, "rules_expiry", None))

    def _validate_credential(self, names, spec):
        """Validate an agent's credential request and rewrite `spec` to what the card shows.
        There is no value here by design: the human types it on the approval page."""
        if not self.credreq_cfg["enabled"]:
            raise PermissionError("credential requests are disabled")
        if len(names) != 1 or not isinstance(names[0], str) or not _NAME_RE.match(names[0]):
            raise ValueError("secret name must be 1-41 chars of a-z 0-9 _ - ")
        bad = [k for k in credreq_mod.FORBIDDEN_KEYS if k in spec]
        if bad:
            raise ValueError("a credential request never carries a value: the human enters it on the "
                             "approval page")
        name = names[0]
        if _UUID_RE.match(name):
            raise ValueError("secret name must be 1-41 chars of a-z 0-9 _ - ")
        ws_change = spec.pop("ws_change", None)
        if ws_change is not None and not isinstance(ws_change, bool):
            raise ValueError("ws_change must be true or false")
        if ws_change:
            return self._validate_ws_change(name, spec)
        replace = spec.get("replace")
        if replace is not None and not isinstance(replace, bool):
            raise ValueError("replace must be true or false")
        if replace:
            return self._validate_replacement(name, spec)
        spec.pop("replace", None)
        if spec.get("kind") == "oauth2":
            return self._validate_oauth2_request(name, spec)
        if name in self.cfg["secrets"] or self._alias_taken(name):
            raise ValueError(f"{name} already exists; to replace its value use `asb update {name}`, or ask "
                             f"the human for a new one with `asb request-credential {name} --replace`")
        kind = spec.get("kind")
        if kind not in credreq_mod.KINDS:
            raise ValueError("kind must be token or login")
        mode = spec.get("cred_mode") or "http"
        if mode not in credreq_mod.MODES:
            raise ValueError("mode must be http or env")
        purpose = credreq_mod.validate_purpose(spec.get("purpose"))
        hosts = spec.get("hosts") or []
        if (not isinstance(hosts, list) or len(hosts) > 10
                or not all(isinstance(h, str) and _HOST_ENTRY_RE.match(h) for h in hosts)):
            raise ValueError("hosts must be up to 10 plain hostnames")
        self._hosts_problem(hosts)
        var = spec.get("var")
        if var is not None and (not isinstance(var, str) or not _VAR_RE.match(var)
                                or _DANGEROUS_VAR_RE.match(var)):
            raise ValueError("variable must look like MY_TOKEN")
        for v in credreq_mod.default_vars(name, kind, var).values():
            if not _VAR_RE.match(v) or _DANGEROUS_VAR_RE.match(v):
                raise ValueError("variable must look like MY_TOKEN")
        ws = None
        if spec.get("ws") is not None:      # the agent's proposal; the human opts in on the entry page
            ws = credreq_mod.ws_proposal(spec["ws"])
            if not hosts:
                raise ValueError("ws only applies to an http credential with allowed_hosts")
            ws_mod.parse_cred_config(ws, list(credreq_mod.default_vars(name, kind, var).values()))
        spec.clear()
        spec.update(kind=kind, cred_mode=mode, purpose=purpose,
                    hosts=sorted(set(h.lower() for h in hosts)), var=var, ws=ws)

    def _validate_oauth2_request(self, name, spec):
        """An agent's request for a new OAuth credential: the non-secret sign-in setup only (oauth2login.py). The
        human enters the client id and secret on the approval page and signs in at the provider; the broker
        exchanges the code. The metadata the sign-in would store is checked by the catalog's own loader now, so
        the human is never sent to sign in for something that cannot be saved."""
        if name in self.RESERVED_NAMES:
            raise ValueError(f"{name} cannot be used as a credential name")
        if name in self.cfg["secrets"] or self._alias_taken(name):
            raise ValueError(f"{name} already exists; to sign in again, open it on the Credentials tab and press "
                             "Sign in again")
        if self._oauth2_item_taken(name):
            raise ValueError(f"another credential already uses the vault item {name}; choose another name")
        if spec.get("cred_mode") not in (None, "", "http") or spec.get("ws") is not None:
            raise ValueError("an oauth2 credential is used in http mode and takes no ws setup")
        purpose = credreq_mod.validate_purpose(spec.get("purpose"))
        setup, token_url, client_id = oauth2login_mod.proposal(spec.get("oauth2"))
        hosts = spec.get("hosts") or []
        if (not isinstance(hosts, list) or len(hosts) > 10
                or not all(isinstance(h, str) and _HOST_ENTRY_RE.match(h) for h in hosts)):
            raise ValueError("hosts must be up to 10 plain hostnames")
        hosts = sorted(set(h.lower() for h in hosts))
        parts = urllib.parse.urlsplit(token_url) if isinstance(token_url, str) else None
        if parts is None or not parts.hostname:
            raise ValueError("token_url must be a plain https URL")
        th = parts.hostname.lower()
        tport = parts.port or (443 if parts.scheme == "https" else 80)
        if not destguard.entry_allows(hosts, th, tport):   # the token endpoint is where the broker sends the secret
            # a bare name allows every port of it, unless the human already limited it to some ports; a bare IP
            # literal allows only 80 and 443
            bare = th not in destguard.host_parts(hosts) and not (parts.port and destguard.parse_ip(th))
            hosts = sorted(set(hosts) | {th if bare else f"{th}:{tport}"})
        if len(hosts) > 10:
            raise ValueError("hosts must be up to 10 plain hostnames")
        self._hosts_problem(hosts)
        var = spec.get("var")
        if var is not None and (not isinstance(var, str) or not _VAR_RE.match(var)
                                or _DANGEROUS_VAR_RE.match(var)):
            raise ValueError("variable must look like MY_TOKEN")
        vars_ = oauth2login_mod.default_vars(name, var)
        for v in vars_.values():
            if not _VAR_RE.match(v) or _DANGEROUS_VAR_RE.match(v):
                raise ValueError("variable must look like MY_TOKEN")
        if not oauth2login_mod.redirect_uri(self.cfg).startswith(("https://", "http://")):
            raise ValueError("this broker has no approve_base_url, so it cannot receive a sign-in")
        self._entry(name, self._oauth2_meta(name, hosts, vars_, setup, token_url, False, "check"))
        spec.clear()
        spec.update(kind="oauth2", cred_mode="http", purpose=purpose, hosts=hosts, var=var, vars=vars_,
                    oauth2=setup, token_url=token_url, client_id=client_id, ws=None)

    def _oauth2_item_taken(self, name):
        """True when another credential already keeps a value in the vault item a new oauth2 credential would use
        (item names compare without case)."""
        return any(str(ref["item"]).lower() == name.lower()
                   for sc in self.cfg["secrets"].values() for ref in sc["vars"].values())

    @staticmethod
    def _oauth2_meta(name, hosts, vars_, setup, token_url, public, by):
        """The broker metadata of a credential made by a web sign-in: the four values as keys of one field (the
        client secret left out for a public client) and the oauth2 setting that refreshes the access token."""
        roles = [r for r in oauth2login_mod.ROLES if not (public and r == "client_secret")]
        o2 = {"token_url": token_url, **{r: vars_[r] for r in roles}, "client_auth": setup["client_auth"]}
        o2.update({k: setup[k] for k in ("scope", "resource", "audience", "auth_url") if setup.get(k) is not None})
        return {"name": name, "vars": {vars_[r]: {"field": "notes", "key": vars_[r]} for r in roles},
                "allowed_hosts": hosts, "approval": "prompt", "oauth2": o2,
                "created": {"by": by, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}

    def oauth2_signin_start(self, user, form, *, rid=None, name=None, peer=None, client_ip=None):
        """The human pressed Continue to sign-in, on an oauth2 credential request (`rid`) or on Sign in again for
        an existing oauth2 credential (`name`). Returns (200, authorization URL), (422, errors) for something the
        human can fix (nothing is kept, the secret is never shown again) or (404, None). The client secret and
        the PKCE verifier stay in memory, in the flow, until the callback."""
        one = lambda k: form.get(k) if isinstance(form.get(k), str) else ""  # noqa: E731
        errs, cid, secret = [], one("client_id").strip(), one("client_secret").strip()
        if rid is not None:
            with self._lock:
                self._expire_locked()
                req = self._by_id.get(rid)
                if (req is None or req.mode != "credential" or req.status != "pending"
                        or req.spec.get("kind") != "oauth2"):
                    return 404, None
            sp = req.spec
            setup, token_url, hosts, target = dict(sp["oauth2"]), sp["token_url"], sp["hosts"], ("request", rid)
            if not oauth2login_mod.client_id_ok(cid):
                errs.append("enter the client ID (printable ASCII, up to 512 characters)")
            if not secret and setup["client_auth"] == "basic":
                errs.append("enter the client secret (a public client without one needs client authentication "
                            "in the form body: ask the agent to request it with --client-auth body)")
        else:
            sc = self.cfg["secrets"].get(name)
            if sc is None or not sc.get("_oauth2") or name in self._internal_secrets()[0]:
                return 404, None
            o2 = sc["_oauth2"]
            setup = {k: o2[k] for k in ("client_auth", "scope", "resource", "audience", "auth_url") if k in o2}
            token_url, hosts, target = o2["token_url"], list(sc["allowed_hosts"]), ("credential", name)
            try:
                setup["auth_url"] = oauth2_mod.parse_auth_url(one("auth_url").strip(), "the sign-in page")
            except ValueError as e:
                errs.append(str(e))
            scope = " ".join(one("scope").split())
            if scope:
                try:
                    setup.update(oauth2_mod.parse_extras({"scope": scope}, ""))
                except ValueError as e:
                    errs.append(str(e))
            else:
                setup.pop("scope", None)
            if cid and not oauth2login_mod.client_id_ok(cid):
                errs.append("the client ID must be printable ASCII, up to 512 characters")
            if secret and not o2["client_secret"]:
                errs.append("this credential is a public client: it has no client secret to replace")
        if secret and not oauth2login_mod.secret_ok(secret):
            errs.append("the client secret must be printable ASCII, up to 4096 characters")
        client_id = cid
        if not errs and not cid:
            try:            # the stored one: public by design (RFC 6749 2.2), and the provider needs it in the link
                client_id = self._oauth2_stored(name, "client_id")
            except (OSError, ValueError, KeyError, BackendError, structured.StructuredError):
                errs.append("could not read the vault; try again")
        redirect = oauth2login_mod.redirect_uri(self.cfg)
        if not redirect.startswith(("https://", "http://")):
            errs.append("this broker has no approve_base_url, so it cannot receive a sign-in")
        if errs:
            return 422, errs
        self.oauth2_flows.drop_for(target)      # one open sign-in per request or credential: the latest
        state, challenge = self.oauth2_flows.start(user=user, target=target, client_id=cid or None,
                                                   client_secret=secret or None, setup=setup, token_url=token_url,
                                                   hosts=hosts, redirect=redirect)
        form.pop("client_secret", None)
        who = target[1] if target[0] == "credential" else None
        self.log("oauth2_signin_started", user=user, request_id=rid, secret=who or (req.names[0] if rid else None),
                 auth_host=urllib.parse.urlsplit(setup["auth_url"]).hostname, peer=peer, client_ip=client_ip,
                 again=rid is None)
        return 200, oauth2login_mod.authorize_url(setup["auth_url"], client_id, redirect, setup, state, challenge)

    def _oauth2_stored(self, name, role):
        """One stored value of an oauth2 credential (signing in again with the client id or secret kept)."""
        sc = self.cfg["secrets"][name]
        ref = sc["vars"][sc["_oauth2"][role]]
        raw = self.backend.get(ref["item"], ref["field"])
        return structured.get(raw, ref["key"]) if ref.get("key") else raw

    def oauth2_callback(self, query, user, *, peer=None, client_ip=None):
        """GET /oauth2/callback from the provider, in the human's browser. Returns (status, outcome, name):
        outcome is a fixed key for the page ("stored", "signed_in", "state", "denied", "exchange", "gone",
        "store"). The state must be one this broker issued, unused, at most ten minutes old and the same signed-in
        user's; the code is exchanged with that flow's PKCE verifier. Nothing the provider sent is echoed except
        a short error code."""
        q = urllib.parse.parse_qs(query or "", keep_blank_values=True)
        get = lambda k: (q.get(k) or [""])[0]  # noqa: E731
        flow = self.oauth2_flows.take(get("state")[:256], user)
        if flow is None:
            self.log("oauth2_signin_refused", user=user, reason="state", peer=peer, client_ip=client_ip)
            return 400, "state", None
        kind, target = flow["target"]
        name = target if kind == "credential" else None
        if get("error") or not get("code"):
            self.log("oauth2_signin_refused", user=user, reason="provider",
                     error=oauth2_mod.error_code(get("error")) if get("error") else "no_code",
                     secret=name, request_id=target if kind == "request" else None)
            return 400, "denied", name
        if kind == "request":
            with self._lock:
                self._expire_locked()       # a request that expired while the human signed in: no code is spent
                req = self._by_id.get(target)
                if req is None or req.status != "pending" or not self.clients.is_active(req.client["id"]):
                    return 410, "gone", None
            name = req.names[0]
            if name in self.cfg["secrets"] or self._alias_taken(name) or self._oauth2_item_taken(name):
                return 409, "store", name   # made or renamed into meanwhile: nothing is exchanged or stored
        elif target not in self.cfg["secrets"] or not self.cfg["secrets"][target].get("_oauth2"):
            return 410, "gone", None
        try:
            secret = flow["client_secret"]
            cid = flow["client_id"]
            if kind == "credential":
                cid = cid or self._oauth2_stored(target, "client_id")
                if secret is None and self.cfg["secrets"][target]["_oauth2"]["client_secret"]:
                    secret = self._oauth2_stored(target, "client_secret")
            form = [("grant_type", "authorization_code"), ("code", get("code")),
                    ("redirect_uri", flow["redirect"]), ("code_verifier", flow["verifier"])]
            form += [p for p in oauth2_mod.grant_form(flow["setup"]) if p[0] != "scope"]
            opener = _opener_for({"fingerprint": None, "verify": True} if kind == "request" else
                                 self._tls_policy([target]), self.dest_guard,
                                 flow["hosts"] if kind == "request" else self._dest_entries([target]))
            access, refresh, lifetime = oauth2_mod.post_grant(
                flow["token_url"], flow["setup"]["client_auth"], cid, secret, form, opener,
                lambda event, **f: self.log(event, user=user, **f), name, "oauth2_signin_failed",
                need_refresh=True)
        except (oauth2_mod.RefreshFailed, BackendError, structured.StructuredError, KeyError, OSError):
            return 502, "exchange", name
        tokens = {"client_id": cid, "client_secret": secret, "refresh_token": refresh, "access_token": access}
        if kind == "request":
            return self._oauth2_finish_request(req, flow, tokens, lifetime, user, peer, client_ip)
        return self._oauth2_finish_again(target, flow, tokens, lifetime, user, peer, client_ip)

    def _oauth2_finish_request(self, req, flow, tokens, lifetime, user, peer, client_ip):
        sp, name = req.spec, req.names[0]
        public = tokens["client_secret"] is None
        vars_ = sp["vars"]
        value = json.dumps({vars_[r]: tokens[r] for r in oauth2login_mod.ROLES if tokens[r] is not None})
        final = {"oauth2_login": True, "name": name, "item": name, "field": "notes", "kind": "oauth2",
                 "cred_mode": "http", "hosts": sp["hosts"], "no_hosts": False, "public": public,
                 "vars": {r: v for r, v in vars_.items() if not (public and r == "client_secret")}}
        if name in self.cfg["secrets"] or self._alias_taken(name) or self._oauth2_item_taken(name):
            return 409, "store", name
        secret = {"value": value, "access": tokens["access_token"], "lifetime": lifetime,
                  "hide": [t for t in (tokens["client_secret"], tokens["refresh_token"]) if t]}
        code, done = self.decide_via("dashboard", req.id, "approve", user, peer=peer, client_ip=client_ip,
                                     credential=(final, secret))
        if done is None:
            return 410, "gone", name
        done.done.wait(15)
        self.oauth2_flows.drop_for(("request", req.id))
        return (200, "stored", name) if done.status in ("approved", "released") else (500, "store", name)

    def _oauth2_finish_again(self, name, flow, tokens, lifetime, user, peer, client_ip):
        """Sign in again: write the new refresh and access tokens (and a client id or secret the human entered)
        into the credential's field under its refresh lock, so no refresh in flight overwrites them, then save the
        sign-in page and scopes to its oauth2 setting if they changed."""
        self.oauth2_flows.drop_for(("credential", name))     # any other open Sign in again of it is void now
        sc = self.cfg["secrets"][name]
        o2 = sc["_oauth2"]
        changed = [r for r in ("client_id", "client_secret") if flow[r] is not None]
        # each value goes where the credential keeps it: the refresh and access tokens are keys of one field
        # (parse_cred_config), a hand-written client id or secret may be a plain field or another field's key
        writes = {}
        for role in ["refresh_token", "access_token"] + changed:
            ref = sc["vars"][o2[role]]
            writes.setdefault((ref["item"], ref["field"]), []).append((ref.get("key"), tokens[role]))
        if any(len(w) > 1 and not all(k for k, _ in w) for w in writes.values()):
            self.log("oauth2_store_failed", secret=name, user=user, error="layout", again=True)
            return 500, "store", name
        try:
            with self.oauth2.lock(name):
                kept = set()        # previous_value is one per item: it keeps the old tokens, written first
                for (item, field), w in writes.items():     # the token field first: dicts keep insertion order
                    if w[0][0]:
                        raw = self.backend.get(item, field)
                        for key, value in w:
                            raw = structured.set_key(raw, key, value)
                    else:
                        raw = w[0][1]
                    self.backend.put(item, field, raw, create=False, keep_previous=str(item).lower() not in kept)
                    kept.add(str(item).lower())
            self.oauth2.seed(name, tokens["access_token"], lifetime)
            self.oauth2.hide(name, [t for t in (tokens["client_secret"], tokens["refresh_token"]) if t])
        except Exception as e:  # noqa: BLE001 -- the class only: an exception could carry a value
            self.log("oauth2_store_failed", secret=name, user=user, error=type(e).__name__, again=True)
            return 500, "store", name
        self.log("oauth2_signed_in", secret=name, user=user, again=True, changed=changed,
                 expires_in=int(lifetime), peer=peer, client_ip=client_ip)
        new_setup = {k: v for k, v in flow["setup"].items() if k in ("auth_url", "scope")}
        old = {k: o2.get(k) for k in ("auth_url", "scope")}
        if {k: new_setup.get(k) for k in old} != old:
            try:
                stored = self.credential_stored_meta(name)
                meta = dict(stored)
                meta["oauth2"] = {**{k: v for k, v in meta["oauth2"].items() if k not in old}, **new_setup}
                r = self.set_credential_meta(name, meta, crededitor_mod.digest(stored),
                                             user, confirm_widen=True, peer=peer, client_ip=client_ip)
                if r["status"] not in ("saved", "unchanged"):
                    return 200, "signed_in_meta", name
            except (OSError, ValueError, KeyError, BackendError):
                return 200, "signed_in_meta", name
        return 200, "signed_in", name

    def _validate_replacement(self, name, spec):
        """An agent's request for a NEW VALUE of an existing credential (it expired, was revoked or
        rotated). Only the purpose and, for a credential with several variables, which one. Like an
        update it changes one value and nothing else: the item, field and key come from the
        credential's own metadata, never from the request, and the allowed hosts and approval policy
        are not touched. The human types the value on the approval page, as for a new credential."""
        if any(spec.get(k) not in (None, [], "") for k in ("kind", "hosts", "cred_mode", "ws")):
            raise ValueError("a replacement takes only a purpose and, for a credential with several "
                             "variables, var: the hosts, kind and mode stay as they are")
        secrets_cfg = self.cfg["secrets"]
        if name not in secrets_cfg or name in self._internal_secrets()[0]:
            if not self._backend_ok:
                raise ValueError("unknown secret name, but the credential backend is not "
                                 "healthy (the catalog may be empty or stale): ask the "
                                 "operator to check `asb status` and the store key")
            raise ValueError("unknown secret name")
        sc = secrets_cfg[name]
        if sc.get("ssh"):
            raise ValueError("an SSH key cannot be replaced this way; store the new key as a new credential")
        purpose = credreq_mod.validate_purpose(spec.get("purpose"))
        vars_ = sc["vars"]
        var = spec.get("var")
        if var is not None and (not isinstance(var, str) or not _VAR_RE.match(var)):
            raise ValueError("variable must look like MY_TOKEN")
        if var is None:
            if len(vars_) != 1:
                raise ValueError("this secret has several variables; say which with var")
            var = next(iter(vars_))
        if var not in vars_:
            raise ValueError(f"{name} has no variable {var}")
        ref = vars_[var]
        spec.clear()
        spec.update(replace=True, kind="token", cred_mode=None, purpose=purpose, var=var,
                    hosts=list(sc.get("allowed_hosts") or []), item=ref["item"],
                    field=ref.get("field") or "auto", key=ref.get("key"))

    def _validate_ws_change(self, name, spec):
        """An agent's proposal to set (or remove, `ws: null`) the WebSocket setup of an existing credential. It
        changes nothing until the human approves it on the approval page; the proposal must pass the catalog's
        own validator now, so the human is never asked about something that cannot be saved."""
        if any(spec.get(k) not in (None, [], "", False) for k in ("kind", "hosts", "cred_mode", "var", "replace")):
            raise ValueError("a WebSocket setup change takes only a purpose and ws: the hosts, kind, mode and "
                             "variables stay as they are")
        secrets_cfg = self.cfg["secrets"]
        if name not in secrets_cfg or name in self._internal_secrets()[0]:
            raise ValueError("unknown secret name")
        sc = secrets_cfg[name]
        if sc.get("ssh") or not sc.get("allowed_hosts"):
            raise ValueError("ws only applies to an http credential with allowed_hosts")
        if backend_base.CAP_SET_META not in self.backend.capabilities:
            raise ValueError("this vault backend cannot store metadata, so a WebSocket setup cannot be changed")
        purpose = credreq_mod.validate_purpose(spec.get("purpose"))
        ws = None if spec.get("ws") in (None, "off") else credreq_mod.ws_proposal(spec["ws"])
        before = sc["_meta"].get("ws")
        if ws == before:
            raise ValueError(f"{name} already has this WebSocket setup")
        meta = {k: v for k, v in sc["_meta"].items() if k != "ws"}
        if ws is not None:
            meta["ws"] = ws
        self._entry(sc["_item"], meta)      # ValueError (the loader's fixed text) for a setup it would reject
        ref = next(iter(sc["vars"].values()))
        try:
            meta_sha = crededitor_mod.digest(self.credential_stored_meta(name))   # what the card shows, exactly
        except (OSError, ValueError, KeyError, BackendError):
            raise ValueError("could not read the vault; try again") from None
        spec.clear()
        spec.update(ws_change=True, kind="ws", cred_mode=None, purpose=purpose, ws=ws, ws_before=before,
                    hosts=list(sc["allowed_hosts"]), item=sc["_item"], field=ref.get("field") or "auto",
                    meta_sha=meta_sha)

    def _credential_pending(self, req):
        """Hand a validated request to the human. High by code with no model call, never
        auto-approved, notified by name only with no action buttons: only the approval page
        can decide it, after the human typed the value there."""
        a = risk_mod.assess("credential", req.names, {}, None)
        req.risk = {k: a[k] for k in ("level", "model", "reasons")}
        self.audit("assessed", req, model=None, reasons=a["reasons"], summary_source=None,
                   summary_reason=None)
        try:
            self._push(req)
        except Exception as e:  # noqa: BLE001 -- a request must always settle; the notify error text is never kept
            self._fail_notify(req, e)
        return req

    def _exec_unpinned_pending(self, req):
        """Hand a remote command for a new, same-key-elsewhere or changed host to the human. Assessed like any
        remote command (description and the model's reasons), but the level is HIGH by code and nothing can
        approve it but a person on the approval page: no rule, `approval: allow`, grant, Always or SSH-rule chip
        is consulted, and no notification button exists (as for sudo)."""
        notes = guidance_mod.for_names(self.cfg["secrets"], req.names)
        a = self._exec_assess(req, notes)
        why = {"new": "the host key has not been pinned for this host and port",
               "same_key_elsewhere": "this host and port are not pinned (the key is pinned on another port)",
               "changed": "the host key differs from the pinned one"}[req.spec["host_state"]]
        a["level"], a["reasons"] = "high", [why] + list(a["reasons"])
        req.summary, req.risk = a["summary"], {k: a[k] for k in ("level", "model", "reasons")}
        req.summary_model = a.get("summary_model") if a.get("summary_source") != "deterministic" else None
        req.summary_source = a.get("summary_source")
        req.summary_reason, req.summary_rule = a.get("summary_reason"), a.get("summary_rule")
        req.summary_pending = bool(a.get("summary_pending"))
        if not req.summary_pending:
            self._count_description(req)
        self.audit("assessed", req, model=a["model"], reasons=a["reasons"],
                   summary_source=a.get("summary_source"), summary_reason=a.get("summary_reason"),
                   summary_rule=a.get("summary_rule"))
        if a.get("summary_late") is not None:
            a["summary_late"].add_done_callback(lambda f, r=req: self._description_arrived(r, f))
        if a.get("rating_late") is not None:
            req._rating_late = a["rating_late"]      # YOLO mode waits for it (yolo.py)
            a["rating_late"].add_done_callback(lambda f, r=req: self._rating_arrived(r, f))
        try:
            self._push(req)
        except Exception as e:  # noqa: BLE001 -- a request must always settle; the notify error text is never kept
            self._fail_notify(req, e)
        return req

    def _sudo_pending(self, req):
        """Hand a validated root-command request to the human. The description comes from the same
        analyzer as any command's, but the level is high by code (see risk.assess); never
        auto-approved (no policy, grant or standing rule reaches this mode), and no notification
        button can decide it: only the approval page can."""
        a = risk_mod.assess("sudo", req.names, req.spec, self.summarizer)
        req.summary, req.risk = a["summary"], {k: a[k] for k in ("level", "model", "reasons")}
        if self._root_grant_claim(req):         # a root grant the human made for this machine
            return req
        req.summary_model = a.get("summary_model") if a.get("summary_source") != "deterministic" else None
        req.summary_source = a.get("summary_source")
        req.summary_reason, req.summary_rule = a.get("summary_reason"), a.get("summary_rule")
        req.summary_pending = bool(a.get("summary_pending"))
        if not req.summary_pending:
            self._count_description(req)
        self.audit("assessed", req, model=a["model"], reasons=a["reasons"],
                   summary_source=a.get("summary_source"), summary_reason=a.get("summary_reason"),
                   summary_rule=a.get("summary_rule"))
        if a.get("summary_late") is not None:    # display only, as for any command
            a["summary_late"].add_done_callback(lambda f, r=req: self._description_arrived(r, f))
        try:
            self._push(req)
        except Exception as e:  # noqa: BLE001 -- a request must always settle; the notify error text is never kept
            self._fail_notify(req, e)
        return req

    def _credential_check(self, req, form):
        """The human's submission -> (final, secret, errors). `form` maps field -> str. Nothing
        is stored or claimed here; on any error the request stays pending and the page is shown
        again WITHOUT the secret. `final` is the non-secret outcome (name, item, field, hosts,
        vars, kind, mode); `secret` is {"token": ..} or {"username": .., "password": ..}."""
        errs, sp = [], req.spec
        one = lambda k: form.get(k) if isinstance(form.get(k), str) else ""  # noqa: E731
        if sp.get("replace"):
            return self._replacement_check(req, one)
        if sp.get("kind") == "oauth2":  # decided only by a finished sign-in (oauth2_callback), never by a form
            return {}, {}, ["sign in on the approval page"], {}
        if sp.get("ws_change"):         # nothing to enter: approving the shown change is the whole decision
            return ({"ws_change": True, "name": req.names[0], "item": sp["item"], "field": sp["field"],
                     "ws": sp["ws"], "ws_before": sp["ws_before"], "hosts": sp["hosts"],
                     "meta_sha": sp["meta_sha"]}, {}, [], {})
        name = one("name").strip()
        if not _NAME_RE.match(name) or _UUID_RE.match(name):
            errs.append("name must be 1-41 chars of a-z 0-9 _ -")
        elif name in self.cfg["secrets"]:
            errs.append(f"{name} already exists; choose another name (to replace a value use `asb update`)")
        mode = one("cred_mode") or sp["cred_mode"]
        if mode not in credreq_mod.MODES:
            errs.append("mode must be http or env")
            mode = sp["cred_mode"]
        hosts, raw_hosts = [], re.split(r"[,\s]+", one("hosts").strip().lower())
        for h in raw_hosts:
            if not h:
                continue
            if "://" in h:
                h = urllib.parse.urlsplit(h).hostname or ""
            if not _HOST_ENTRY_RE.match(h):
                errs.append("hosts must be plain host names, separated by commas or spaces")
                break
            why = self.dest_guard.entry_problem(h, from_store=True)
            if why:
                errs.append(why)
                break
            hosts.append(h)
        hosts = sorted(set(hosts))
        if len(hosts) > 10:
            errs.append("at most 10 hosts")
        no_hosts = one("no_hosts") == "1"
        if not hosts and not (mode == "env" and no_hosts):
            errs.append("allowed hosts are required, so the credential can only be sent where you intend "
                        "(or choose mode env and tick the no-host-restriction box)")
        if hosts and no_hosts:
            errs.append("either list hosts or tick no host restriction, not both")
        var = one("var").strip() or None
        var = var.upper() if var else None
        if var is not None and (not _VAR_RE.match(var) or _DANGEROUS_VAR_RE.match(var)):
            errs.append("variable must look like MY_TOKEN (and not a name that changes how processes run)")
            var = None
        kind = sp["kind"]
        secret = {}
        if kind == "login":
            user, pw = one("username").strip(), one("password").rstrip("\r\n")
            if not user or not pw:
                errs.append("enter both the username and the password")
            secret = {"username": user, "password": pw}
        else:
            tok = one("token").strip()
            if not tok:
                errs.append("enter the token")
            secret = {"token": tok}
        for k, v in secret.items():
            if "\x00" in v or len(v) > credreq_mod.MAX_SECRET_CHARS or (
                    k != "password" and re.search(r"[\x00-\x1f\x7f]", v)):
                errs.append(f"the {k} is too long or contains control characters")
                secret[k] = ""
        item = name
        vars_ = credreq_mod.default_vars(name, kind, var) if _NAME_RE.match(name) else {}
        for v in vars_.values():
            if not _VAR_RE.match(v) or _DANGEROUS_VAR_RE.match(v):
                errs.append("variable must look like MY_TOKEN")
                break
        for other, sc in self.cfg["secrets"].items():
            for ref in sc["vars"].values():
                if str(ref["item"]).lower() == item.lower():
                    errs.append(f"vault item {item!r} is already used by {other}")
                    break
        final = {"name": name, "item": item, "field": "notes", "kind": kind, "cred_mode": mode,
                 "hosts": hosts, "no_hosts": bool(no_hosts and not hosts), "vars": vars_,
                 "var_input": var,
                 "ws": sp.get("ws") if one("allow_ws") == "1" else None,
                 "real_login": kind == "login" and backend_base.CAP_CREATE_LOGIN in self.backend.capabilities}
        if not errs:
            # dry-run the metadata exactly as the catalog will read it back
            try:
                self._entry(item, self._credential_meta(final, "check"))
            except ValueError as e:
                errs.append(str(e)[:160])
        values = {"name": name, "hosts": ", ".join(hosts), "var": one("var").strip(),
                  "cred_mode": mode, "no_hosts": "1" if no_hosts else "", "allow_ws": one("allow_ws") == "1"}
        return final, secret, errs, values

    def _replacement_check(self, req, one):
        """The human's submission for a replacement: one value, and nothing else is read from the form
        (the name, hosts, mode and variable cannot be changed here). Same return shape as
        _credential_check."""
        sp, errs = req.spec, []
        tok = one("token").strip()
        if not tok:
            errs.append("enter the new value")
        if "\x00" in tok or len(tok) > credreq_mod.MAX_SECRET_CHARS or re.search(r"[\x00-\x1f\x7f]", tok):
            errs.append("the value is too long or contains control characters")
            tok = ""
        final = {"replace": True, "name": req.names[0], "item": sp["item"], "field": sp["field"],
                 "key": sp.get("key"), "var": sp["var"], "kind": "token", "hosts": sp["hosts"]}
        return final, {"token": tok}, errs, {}

    @staticmethod
    def _credential_meta(final, by):
        """The broker metadata for a new credential-request item (the catalog entry)."""
        field = final["field"]
        if final.get("real_login"):     # a Login item: each variable is one of its own fields
            vars_ = {v: {"field": role} for role, v in final["vars"].items()}
        elif final["kind"] == "login":
            vars_ = {v: {"field": field, "key": role} for role, v in final["vars"].items()}
        else:
            vars_ = {v: {"field": field} for v in final["vars"].values()}
        meta = {"name": final["name"], "vars": vars_, "allowed_hosts": final["hosts"], "approval": "prompt",
                "created": {"by": by, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}
        if final.get("ws") is not None:     # the agent proposed it and the human ticked the box
            meta["ws"] = final["ws"]
        return meta

    def submit_credential(self, rid, form, actor, *, peer=None, client_ip=None):
        """The human pressed Store. Validates the submission and, only if it is complete and
        valid, decides the request (approve) with the value; the vault write then runs in the
        background like any release. Returns (code, req, errors, values): 200 accepted; 422 a
        problem the human can fix (request still pending, nothing claimed, errors and the
        non-secret values to show again); 404/410 unknown or already handled. The secret is
        never logged or returned."""
        with self._lock:
            self._expire_locked()
            req = self._by_id.get(rid)
            if req is None or req.mode != "credential":
                return 404, None, [], {}
            if req.status != "pending":
                return 410, req, [], {}
        final, secret, errs, values = self._credential_check(req, form)
        if errs:
            self.audit("credential_refused", req, approver=actor, approver_ip=client_ip,
                       problems=len(errs))
            return 422, req, errs, values
        code, done = self.decide_via("dashboard", rid, "approve", actor, peer=peer, client_ip=client_ip,
                                     credential=(final, secret))
        if done is None:
            return (410 if code in (404, 410) else code), req, [], values
        return 200, done, [], values

    def _validate_store(self, names, spec, client=None):
        """Validate (and fill defaults for) a request to create/update a credential."""
        if len(names) != 1 or not _NAME_RE.match(names[0]):
            raise ValueError("secret name must be 1-41 chars of a-z 0-9 _ - ")
        name, op = names[0], spec.get("op")
        keys = spec.pop("keys", None)
        if keys not in (None, False, True):
            raise ValueError("keys must be true or false")
        if keys and op != "create":
            raise ValueError("keys applies when creating a credential; change one key with an update and var")
        if keys and spec.get("ssh"):
            raise ValueError("keys does not apply to an ssh key")
        if keys and spec.get("var"):
            raise ValueError("keys names the variables itself; leave out var")
        add, rem = spec.pop("add_hosts", None), spec.pop("remove_hosts", None)
        pins, keep, verify = spec.pop("tls_pins", None), spec.pop("keep_old_pins", None), spec.pop("tls_verify", None)
        if pins is not None or keep is not None or verify is not None:
            if op != "update":
                raise ValueError("tls_pins, keep_old_pins and tls_verify apply to an update")
            if add or rem:
                raise ValueError("a TLS pin change and a host change are separate updates")
            return self._validate_tls_change(name, spec, pins, keep, verify, client)
        if op == "update" and (add or rem):
            return self._validate_host_change(name, spec, add, rem)
        if add or rem:
            raise ValueError("add_hosts and remove_hosts apply to an update")
        value = spec.get("value")
        if not isinstance(value, str) or not value or "\x00" in value:
            raise ValueError("value must be a non-empty string")
        if len(value.encode()) > MAX_STORE_VALUE:
            raise ValueError(f"value is larger than {MAX_STORE_VALUE} bytes")
        spec["value_bytes"] = len(value.encode())
        secrets_cfg = self.cfg["secrets"]
        if spec.get("ssh") and op == "create":
            try:
                spec["ssh_public_key"] = sshkey.public_line(sshkey.load_private(value))
            except sshkey.SshKeyError as e:
                raise ValueError(str(e)) from None
            spec["allowed_hosts"] = spec.get("allowed_hosts") or []
        elif spec.get("ssh"):
            raise ValueError("--ssh applies when creating a credential; an update keeps its type")
        if op == "update" and secrets_cfg.get(name, {}).get("ssh"):
            try:
                same = sshkey.public_line(sshkey.load_private(value)) == secrets_cfg[name]["ssh_public_key"]
            except sshkey.SshKeyError as e:
                raise ValueError(str(e)) from None
            if not same:
                raise ValueError("the new key has a different public key; store it as a new credential")
        if op == "create":
            if name in secrets_cfg or self._alias_taken(name):
                raise ValueError(f"{name} already exists; use update")
            hosts = spec.get("allowed_hosts")
            if (not isinstance(hosts, list) or not (0 if spec.get("ssh") else 1) <= len(hosts) <= 10
                    or not all(isinstance(h, str) and _HOST_ENTRY_RE.match(h) for h in hosts)):
                raise ValueError("allowed_hosts must be 1-10 plain hostnames")
            self._hosts_problem(hosts)
            spec["allowed_hosts"] = sorted(set(h.lower() for h in hosts))
            spec["field"] = spec.get("field") or ("private_key" if spec.get("ssh") else "notes")
            if spec.get("ssh") and spec["field"] != "private_key":
                raise ValueError("an ssh key is stored in an SSH key item (field private_key)")
            spec["item"] = spec.get("item") or name
            spec["var"] = spec.get("var") or re.sub(r"[^A-Za-z0-9]", "_", name).upper() + (
                "_SSH_KEY" if spec.get("ssh") else "_TOKEN")
            if not _FIELD_RE.match(spec["field"]) or spec["field"] in \
                    backend_base.RESERVED_FIELDS:
                raise ValueError("bad field name")
            if not _ITEM_RE.match(spec["item"]) or _UUID_RE.match(spec["item"]):
                raise ValueError("bad item name")
            if not keys and not _VAR_RE.match(spec["var"]):     # with keys every variable is named by a key
                raise ValueError("variable must look like MY_TOKEN")
            if keys:
                spec["vars"] = self._store_keys(value, spec["field"])
            internal_now = self._internal_secrets()[0]
            for other, sc in secrets_cfg.items():
                if other in internal_now:
                    continue            # refused by _deny_internal with the generic text
                for ref in sc["vars"].values():
                    if str(ref["item"]).lower() == spec["item"].lower():
                        raise ValueError(f"vault item {spec['item']!r} is already used by {other}")
        elif op == "update":
            if name not in secrets_cfg or name in self._internal_secrets()[0]:
                if not self._backend_ok:
                    raise ValueError("unknown secret name, but the credential backend is not "
                                     "healthy (the catalog may be empty or stale): ask the "
                                     "operator to check `asb status` and the store key")
                raise ValueError("unknown secret name")
            for k in ("allowed_hosts", "item"):
                if spec.get(k):
                    raise ValueError(f"{k} cannot be changed by an update")
            vars_ = secrets_cfg[name]["vars"]
            var = spec.get("var")
            if var is None:
                if len(vars_) != 1:
                    raise ValueError("this secret has several variables; say which with var")
                var = next(iter(vars_))
            if var not in vars_:
                raise ValueError(f"{name} has no variable {var}")
            ref = vars_[var]
            spec["var"], spec["item"], spec["field"] = var, ref["item"], ref.get("field") or "auto"
            spec["key"] = ref.get("key")
        else:
            raise ValueError("op must be create or update")

    _KEY_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")    # a key safe to name in an error

    @staticmethod
    def _store_keys(value, field):
        """`store --keys`: the value is KEY=value lines or a JSON object; each key becomes a variable of the
        same name, mapped to that key of `field`. Errors are fixed text and name at most a key (never a value,
        and a key only when it is a plain name)."""
        try:
            pairs = structured.entries(value)
        except structured.StructuredError:
            raise ValueError("with keys, the value must be a JSON object or KEY=value lines") from None
        if not 2 <= len(pairs) <= 20:
            raise ValueError("with keys, the value needs 2 to 20 keys")
        out = {}
        for k, v in pairs:
            label = k if Broker._KEY_NAME_RE.match(k) else "(not a plain name)"
            if not _VAR_RE.match(k) or _DANGEROUS_VAR_RE.match(k):
                raise ValueError(f"with keys, each key must look like MY_TOKEN: {label}")
            if k in out:
                raise ValueError(f"with keys, a key appears twice: {k}")
            if not isinstance(v, str):
                raise ValueError(f"with keys, each value must be text: {k}")
            if not v:
                raise ValueError(f"with keys, a key has an empty value: {k}")
            if "\x00" in v:            # JSON hides a NUL as \u0000 from the check on the whole value
                raise ValueError(f"with keys, a value contains a NUL byte: {k}")
            out[k] = {"field": field, "key": k}
        return out

    def _validate_store_as(self, spec):
        """`asb http ... --store-as NEW=json:$.path --hosts H`: the response's value becomes a NEW credential,
        stored by the broker and never returned. The new credential passes every check `asb store` makes (name,
        hosts and destinations, variable, vault item); the value is checked when it arrives."""
        sa = spec["store_as"]
        if spec.get("download") or spec.get("session") is not None or "plan" in spec:
            raise ValueError("--store-as is a plain http call: not with --session, --plan or -o")
        if not isinstance(sa, dict) or set(sa) - {"name", "from", "hosts", "var"}:
            raise ValueError("store_as is {name, from, hosts, var}")
        name, src = sa.get("name"), sa.get("from")
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise ValueError("secret name must be 1-41 chars of a-z 0-9 _ - ")
        if not isinstance(src, str):
            raise ValueError("store_as.from is json:$.a.b or header:NAME")
        _, kind, arg = sessions_mod.parse_capture("V=" + src)
        if kind not in ("json", "header"):
            raise ValueError("store_as.from is json:$.a.b or header:NAME")
        if name in self._internal_secrets()[0]:
            raise ValueError(f"{name} already exists; use update")
        probe = {"op": "create", "value": "x", "allowed_hosts": sa.get("hosts"), "var": sa.get("var")}
        self._validate_store([name], probe)     # name free, hosts and destinations, variable, vault item
        spec["store_as"] = {"name": name, "from": src, "kind": kind, "arg": arg, "hosts": probe["allowed_hosts"],
                            "var": probe["var"], "item": probe["item"], "field": probe["field"]}

    def _validate_host_change(self, name, spec, add, rem):
        """An update that changes which hosts a credential may be used against, and nothing else. It never
        carries a value (rotate the value in a separate update), always needs a human, and is rated high:
        the allowed hosts are what keeps a credential from being sent to a server an agent picked."""
        secrets_cfg = self.cfg["secrets"]
        if name not in secrets_cfg or name in self._internal_secrets()[0]:
            raise ValueError("unknown secret name")
        sc = secrets_cfg[name]
        if sc.get("ssh"):
            raise ValueError("an ssh key's hosts are not changed this way")
        if spec.get("value") is not None or spec.get("var") or spec.get("field") or spec.get("item") \
                or spec.get("allowed_hosts") or spec.get("ssh"):
            raise ValueError("a host change carries only add_hosts / remove_hosts, no value or other field")
        lists = {}
        for label, hosts in (("add_hosts", add), ("remove_hosts", rem)):
            hosts = hosts or []
            if (not isinstance(hosts, list) or len(hosts) > 10
                    or not all(isinstance(h, str) and _HOST_ENTRY_RE.match(h) for h in hosts)):
                raise ValueError(f"{label} must be up to 10 plain hostnames")
            lists[label] = sorted({h.lower() for h in hosts})
        add, rem = lists["add_hosts"], lists["remove_hosts"]
        if set(add) & set(rem):
            raise ValueError("a host cannot be both added and removed")
        before = list(sc.get("allowed_hosts") or [])
        if set(rem) - set(before):
            raise ValueError(f"{', '.join(sorted(set(rem) - set(before)))} is not an allowed host of {name}")
        if set(add) & set(before):
            raise ValueError(f"{', '.join(sorted(set(add) & set(before)))} is already an allowed host of {name}")
        self._hosts_problem(add)
        after = sorted((set(before) - set(rem)) | set(add))
        if not after:
            raise ValueError("a credential keeps at least one allowed host")
        if len(after) > 10:
            raise ValueError("a credential has at most 10 allowed hosts")
        ref = next(iter(sc["vars"].values()))
        spec.clear()
        spec.update(op="update", add_hosts=add, remove_hosts=rem, hosts_before=sorted(before), hosts_after=after,
                    item=sc["_item"], field=ref.get("field") or "auto", value=None, value_bytes=0)

    def _validate_tls_change(self, name, spec, pins, keep, verify, client=None):
        """An update that changes how the broker checks a credential's server certificate, and nothing else
        (see tlspin.py): new pins, read from the server by the broker (`{"host"}`, preferred: the agent then
        cannot choose the pin) or given by the agent and confirmed by the server (`{"fingerprint", "host"?}`),
        or `tls_verify: "ca"` to drop the pins and verify the normal certificate chain. Always a human decision,
        rated high: the pin is what keeps a credential from being sent to whatever answers on its address.

        It re-pins a pinned credential (or pins one whose verification is off); it never turns a credential that
        verifies the certificate chain into a pinned one (that drops the CA and host name checks: a human does it
        in the credential editor). Every entry is checked before the broker reads any certificate, and the reads
        are refused for a client that may not make a request now."""
        secrets_cfg = self.cfg["secrets"]
        if name not in secrets_cfg or name in self._internal_secrets()[0]:
            raise ValueError("unknown secret name")
        sc = secrets_cfg[name]
        if sc.get("ssh"):
            raise ValueError("an ssh key has no TLS pin")
        if spec.get("value") is not None or spec.get("var") or spec.get("field") or spec.get("item") \
                or spec.get("allowed_hosts") or spec.get("ssh") or spec.get("keys"):
            raise ValueError("a TLS pin change carries only tls_pins / keep_old_pins / tls_verify, "
                             "no value or other field")
        hosts = list(sc.get("allowed_hosts") or [])
        if not hosts:
            raise ValueError(f"{name} has no allowed hosts, so no TLS pin")
        tls = sc.get("_tls") or {}
        before, verify_before = sorted(tls.get("fingerprint") or ()), tls.get("verify", True)
        if keep not in (None, True, False):
            raise ValueError("keep_old_pins must be true or false")
        if verify is not None:
            if verify != "ca":
                raise ValueError('tls_verify must be "ca" (drop the pins and verify the certificate chain)')
            if pins is not None or keep is not None:
                raise ValueError("tls_verify ca drops every pin; leave out tls_pins and keep_old_pins")
            if not before and verify_before:
                raise ValueError(f"{name} already verifies the certificate chain (it has no pin)")
            tc = {"mode": "ca", "pins": [], "keep_old": False, "after": []}
        else:
            if not before and verify_before:
                raise ValueError(f"{name} verifies the certificate chain and has no pin; pinning it would turn "
                                 "that check off, so only a human does it (in the credential editor)")
            if not isinstance(pins, list) or not 1 <= len(pins) <= tlspin_mod.MAX_CHANGE:
                raise ValueError(f"tls_pins must be a list of 1 to {tlspin_mod.MAX_CHANGE} entries")
            keep = bool(keep)
            if keep and not before:
                raise ValueError(f"{name} has no pin to keep; leave out keep_old_pins")
            asked = [self._tls_pin_parse(name, hosts, p) for p in pins]     # every entry first, then any read
            if len({(p["host"], p["port"]) for p in asked}) != len(asked):
                raise ValueError("a host is named twice")
            named = {(p["host"], p["port"]) for p in asked}
            uncovered = sorted(e for e in _host_list(hosts)
                               if (destguard.split_entry(e)[0].lower(), destguard.split_entry(e)[1] or 443) not in named)
            if uncovered and not keep:
                raise ValueError(f"the new pins would not cover {', '.join(uncovered)} (an allowed host of {name}); "
                                 "pin it too, or keep the current pins as well (keep_old_pins)")
            self._tls_read_precheck(client, name)
            out = [self._tls_pin_read(p, hosts, client) for p in asked]
            after = sorted(set(before) | {p["fp"] for p in out}) if keep else sorted({p["fp"] for p in out})
            if after == before:
                raise ValueError(f"{name} is already pinned to {tlspin_mod.shows(before)}; nothing would change")
            if len(after) > tlspin_mod.MAX_PINS:
                raise ValueError(f"a credential has at most {tlspin_mod.MAX_PINS} TLS pins")
            tc = {"mode": "pin", "pins": out, "keep_old": keep, "after": after}
        tc.update(before=before, verify_before=verify_before, hosts=_host_list(hosts))
        ref = next(iter(sc["vars"].values()))
        spec.clear()
        spec.update(op="update", tls_change=tc, item=sc["_item"], field=ref.get("field") or "auto", value=None,
                    value_bytes=0)

    def _tls_pin_parse(self, name, hosts, p):
        """One entry of a pin change, checked without any network access -> {"host", "port", "typed"}. The host
        is one of the credential's; the port is one its entries name for that host, or 443 for a bare entry
        (never another port of a bare host name: a read happens before anyone approves, so it reaches only an
        address and port a human listed). Without a port, the one its entry names, else 443."""
        if not isinstance(p, dict) or set(p) - {"host", "fingerprint"}:
            raise ValueError('each tls_pins entry is {"host"} or {"fingerprint", "host"}')
        typed = None
        if p.get("fingerprint") is not None:
            typed = tlspin_mod.norm(p["fingerprint"])
            if typed is None:
                raise ValueError("a fingerprint is sha256:<64 hex digits>")
        entry = p.get("host")
        if entry is None:
            if typed is None:
                raise ValueError('each tls_pins entry is {"host"} or {"fingerprint", "host"}')
            if len(hosts) != 1:
                raise ValueError(f"{name} has several hosts; name the one this fingerprint is for (host)")
            entry = hosts[0]
        host, port = destguard.split_entry(entry) if isinstance(entry, str) else (None, None)
        if host is None:
            raise ValueError("a tls_pins host is a host or host:port from the credential's allowed hosts")
        host = host.lower()
        ents = [str(e).lower() for e in hosts]
        if port is None:
            ports = sorted({q for e in ents for h, q in [destguard.split_entry(e)] if h == host and q is not None})
            port = 443 if host in ents or len(ports) != 1 else ports[0]
        if not (f"{host}:{port}" in ents or (port == 443 and host in ents)):
            raise ValueError(f"{host}:{port} is not an allowed host of {name} (a certificate is read only from a "
                             "host:port its allowed hosts name, or port 443 of a host they name)")
        if self.dest_guard.entry_problem(f"{host}:{port}", from_store=False):
            raise ValueError("that host is not allowed as a destination")
        return {"host": host, "port": port, "typed": typed}

    def _tls_read_precheck(self, client, name):
        """Refuse a certificate read for a request `create` would refuse now (a revoked or disabled client, too many
        requests pending, the credential being renamed or deleted), so it cannot make the broker connect anywhere."""
        if client is None:
            return
        with self._lock:
            self._expire_locked()       # as create() does: an expired request is no longer pending
            if self._is_cred_busy([name]):
                raise ValueError("this credential is being modified; try again")
            if not self.clients.is_active(client["id"]):
                raise ValueError("this client may not make requests now")
            if sum(r.status == "pending" and r.mode not in ("guidance", "rules", "plan")
                   for r in self._by_id.values()) >= MAX_PENDING:
                raise ValueError("too many pending requests")

    def _tls_pin_read(self, p, hosts, client):
        """The entry with the fingerprint the server presents now: read by the broker (`source` "read"), or the
        agent's own when the server presents exactly it (`source` "agent"). Fails closed: a fingerprint the
        server does not confirm (another one, unreachable, or no read allowed now) is refused, never shown."""
        host, port, typed = p["host"], p["port"], p["typed"]
        if not self._cert_fetch_allowed(("agent", (client or {}).get("id"))):
            raise ValueError("too many certificate reads; wait a minute")
        try:
            seen = hashlib.sha256(self._peer_certificate(host, port, hosts)).hexdigest()
        except (OSError, ValueError) as e:
            label = errclass.public(errclass.classify(e))
            raise ValueError(f"could not read the certificate of {host}:{port}: {label}") from None
        if typed is not None and typed != seen:
            raise ValueError(f"{host}:{port} presents {tlspin_mod.show(seen)}, not the fingerprint given")
        return {"host": host, "port": port, "fp": seen, "source": "read" if typed is None else "agent"}

    def _validate_ssh_sign(self, names, spec):
        if len(names) != 1 or not self.cfg["secrets"][names[0]].get("ssh"):
            raise ValueError("ssh signing needs exactly one ssh key secret")
        if self.cfg["secrets"][names[0]].get("ssh_agent") == "off":
            # the host has moved to `asb exec`: signing is closed for this key (refused before any host policy)
            raise SshRefused("ssh signing is turned off for this key", "ssh_agent_off")
        try:
            data = base64.b64decode(spec.get("data_b64") or "", validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("data_b64 is not valid base64") from None
        if not data or len(data) > sshkey.MAX_SIGN_DATA:
            raise ValueError(f"data must be 1-{sshkey.MAX_SIGN_DATA} bytes")
        flags = spec.get("flags", 0)
        if not isinstance(flags, int) or isinstance(flags, bool) or not 0 <= flags < 64:
            raise ValueError("bad flags")
        sc = self.cfg["secrets"][names[0]]
        spec["data"], spec["flags"] = data, flags
        spec["data_bytes"] = len(data)
        spec["fingerprint"] = sshkey.fingerprint(sshkey.blob_from_line(sc["ssh_public_key"]))
        spec["host"] = host = self._ssh_host(data, spec.get("binds"), spec.get("claimed_dest"), sc,
                                  spec.get("bind_overflow"))
        if host is not None:
            self._ssh_host_names(host, spec.pop("suggested_dest", None))
        spec.pop("suggested_dest", None)
        spec["ssh"] = sshkey.describe_data(data, host_known=bool(host and host.get("fp")))
        spec["ssh"]["headline"] = sshkey.headline(spec["ssh"], host)
        spec.pop("binds", None)
        spec.pop("bind_overflow", None)

    def _validate_exec(self, names, spec, secrets_cfg, internal):
        """The key of a remote command (`spec` is already validated and normalized): exactly one ssh key
        credential in the catalog. The HOST is judged by _exec_host_state (a host the key does not pin is no
        longer refused: it goes to a human). The messages never echo the name."""
        if len(names) != 1:
            raise ValueError("a remote command names exactly one ssh key credential")
        n = names[0]
        if n not in secrets_cfg or n in internal:
            raise ValueError("unknown secret name")
        if not secrets_cfg[n].get("ssh"):
            raise ValueError("a remote command needs an ssh key credential")

    def _exec_intake_state(self, names, spec):
        """Mark a validated remote command as waiting for its host check. Nothing is probed here and nothing about the
        host is looked at but the key's own policy: a host the key pins (a `known_hosts` line for the name and port, and
        on `allowed_hosts` when there is a list) is an ordinary request that continues once the check shows the same
        key; any other host is an unpinned request, a human decision whatever the check finds. The request is created
        and returned to the agent at once either way, so what the agent sees never depends on the host answering."""
        sc = self.cfg["secrets"][names[0]]
        raw = ((sc.get("_meta") or {}).get("ssh_hosts") or {}).get("known_hosts") or []
        allowed = (sc.get("ssh_hosts") or {}).get("allowed") or []
        host, port = spec["host"], spec["port"]
        pinned = bool(execprobe_mod.host_allowed(allowed, host) and sshkey.known_host_lines(raw, host, port))
        spec.update(pinned_at_intake=pinned, probe="checking")
        machines = getattr(self, "machines", None)
        # a machine that lists host keys is named only once the probe shows one of them (_exec_name_host)
        machine = (machines.name_for(address=host) if machines is not None and not machines.needs_key(host)
                   else None)
        if machine and machine.lower() != str(host).lower():
            spec["machine"] = machine       # a label for the card, notification and history; nothing reads it
        elif machine is None and machines is not None and not machines.needs_key(host):
            self.machines.rdns(host)        # warm the reverse-DNS cache for the card (an IP literal only)
        if not pinned:
            spec["host_state"] = "checking"

    def _exec_name_host(self, sp, host, fp):
        """Once the host key is known: the machine list's name for it, or (S1) a mismatch when the address is listed
        for a machine with other host keys. A mismatch drops the name; the card shows the warning first."""
        machines = getattr(self, "machines", None)
        if machines is None:
            return
        mm = machines.mismatch(host, fp)
        if mm:
            sp.pop("machine", None)
            sp["machine_mismatch"] = mm
            return
        name = machines.name_for(address=host, fp=fp)
        if name and name.lower() != str(host).lower():
            sp["machine"] = name
        else:
            sp.pop("machine", None)

    def _exec_probe_start(self, req):
        threading.Thread(target=self._exec_probe_job, args=(req,), daemon=True).start()
        return req

    def _exec_probe_job(self, req):
        """The background host check of a remote command (see _exec_intake_state). Always ends by settling."""
        try:
            self._exec_probe_run(req)
        except Exception:  # noqa: BLE001 -- a check must always settle on a fixed label; nothing of it is kept
            try:
                self._exec_probe_failed(req, "unreachable")
            except Exception:  # noqa: BLE001
                pass
        finally:
            req.exec_settled.set()

    def _exec_probe_failed(self, req, label):
        """The check could not read a host key (any host, pinned or not): the client is answered directly with the
        `unreachable` result, and nobody is asked, not even to deny (design: approval-options.md, section 9)."""
        self._exec_unreachable(req, "before_approval", exec_mod.PROBE_REASON.get(label, "no_answer"), label)

    def _exec_unreachable_out(self, req, stage, reason):
        sp = req.spec
        sc = self.cfg["secrets"].get(req.names[0]) or {}
        return {"exit_code": None, "stdout": "", "stderr": "", "truncated": False, "label": "unreachable",
                "unreachable": {"stage": stage, "reason": reason, "host": sp["host"], "port": sp["port"],
                                "account": sp["user"],
                                "hint": exec_mod.unreachable_hint(reason, sp["user"], sp["host"], sp["port"],
                                                                  sc.get("ssh_agent") != "off")}}

    def _exec_unreachable(self, req, stage, reason, detail, precheck=None):
        """Settle a remote command whose server could not be reached. Before approval: the request was never shown to
        anyone (it was `checking`), so it simply ends: no card, no notification, no denial and no cooldown; the client
        gets the result on its poll. After approval the caller delivers the returned result as any run's."""
        out = self._exec_unreachable_out(req, stage, reason)
        if stage == "before_approval":
            with self._lock:
                if req.status != "pending":
                    return None
                req.status, req.result, req.routing = "approved", out, False
                req.spec["probe"] = "unreachable"
        self.audit("exec_unreachable", req, stage=stage, reason=reason, label=detail, auth_precheck=precheck,
                   host=req.spec["host"], port=req.spec["port"], account=req.spec["user"],
                   latency_ms=int((time.time() - req.created) * 1000))
        self._unreachable_burst(req.client)
        if stage == "before_approval":
            req.done.set()
            if self.approver is not None:
                self.approver.feed.bump()
        return out

    UNREACHABLE_BURST = 10          # more than this many unreachable answers a minute from one client is audited

    def _unreachable_burst(self, client):
        cid, now = client["id"], time.time()
        with self._lock:
            times = [t for t in self._unreachable_times.get(cid, []) if now - t < 60] + [now]
            self._unreachable_times[cid] = times[-(self.UNREACHABLE_BURST * 4):]
            burst = len(times) == self.UNREACHABLE_BURST + 1        # once per run of a burst
            if burst:
                self.probe_bursts[cid] = (now, len(times))
        if burst:
            self.log("exec_probe_burst", count=len(times), window_s=60, **self._client_fields(client))

    PRECHECK_TTL = {"accepted": 600, "rejected": 60}
    PRECHECK_PER_SERVER, PRECHECK_OVERALL = 5, 60     # uncached pre-checks per host key / in all, per 10 minutes

    def _exec_precheck(self, req, fp, address):
        """(result, detail, cached) of the auth pre-check for this request on the pinned host key `fp`."""
        sp, name = req.spec, req.names[0]
        sc = self.cfg["secrets"].get(name) or {}
        key_fp = sshkey.fingerprint(sshkey.blob_from_line(sc["ssh_public_key"]))
        ck, now = (fp, sp["port"], sp["user"], key_fp), time.time()
        with self._lock:
            hit = self._precheck_cache.get(ck)
            if hit and hit[1] > now:
                return hit[0], "cached", True
        # the client's own budget first: a client past its limit never spends the server's shared one (N7)
        if not (self._exec_prober.limiter.allow(req.client["id"]) and self._precheck_limiter.allow(fp)):
            return "unknown", "rate_limited", False     # the probe budget is shared: no free server contact
        raw = ((sc.get("_meta") or {}).get("ssh_hosts") or {}).get("known_hosts") or []
        res, detail = execprecheck_mod.check(sp, sshkey.blob_from_line(sc["ssh_public_key"]),
                                             sshkey.known_host_lines(raw, sp["host"], sp["port"]), self.exec_cfg,
                                             connect_ip=address, workdir_base=self._exec_state_dir())
        self._precheck_remember(ck, res)
        return res, detail, False

    def _precheck_remember(self, ck, res):
        if res in self.PRECHECK_TTL:
            with self._lock:
                self._precheck_cache[ck] = (res, time.time() + self.PRECHECK_TTL[res])
                if len(self._precheck_cache) > 1000:
                    for k in sorted(self._precheck_cache, key=lambda k: self._precheck_cache[k][1])[:500]:
                        del self._precheck_cache[k]

    def _exec_probe_run(self, req):
        sp, names, host, port = req.spec, req.names, req.spec["host"], req.spec["port"]
        cid = req.client["id"]
        try:
            res = self.exec_probe(host, port, cid)
        except Exception:  # noqa: BLE001 -- nothing of the exception is kept
            res = {"label": "unreachable"}
        pinned_before = bool(sp.get("pinned_at_intake"))
        if "label" in res:
            self.log("exec_probe", host=host, port=port, outcome=res["label"], pinned=pinned_before, names=names,
                     **self._client_fields(req.client))
            return self._exec_probe_failed(req, res["label"])
        sc = self.cfg["secrets"].get(names[0]) or {}
        raw = ((sc.get("_meta") or {}).get("ssh_hosts") or {}).get("known_hosts") or []
        allowed = (sc.get("ssh_hosts") or {}).get("allowed") or []
        cls = execprobe_mod.classify(host, port, [k["fingerprint"] for k in res["keys"]], raw, allowed)
        self.log("exec_probe", host=host, port=port, outcome="ok", state=cls["state"], pinned=pinned_before,
                 names=names, **self._client_fields(req.client))
        key = next(k for k in res["keys"] if k["fingerprint"] == cls["fingerprint"])
        with self._lock:
            if req.status != "pending":
                return
            if cls["state"] == "pinned":
                sp.pop("host_state", None)
                sp["host_fp"] = cls["fingerprint"]     # what a grant on this command is pinned to
                # "checking" stays until the account pre-check is done: no answer, card or decision before (S9)
            else:
                sp.update(host_state=cls["state"], probe="ready", presented_fp=key["fingerprint"],
                          presented_key=key["key"], presented_type=key["key_type"], pinned_fp=cls["pinned_fp"],
                          same_as=cls["matches"], probe_address=res.get("address"))
                if cls["state"] == "new":
                    sp.update(self._exec_same_server(raw, host, port, key["fingerprint"]))
            self._exec_name_host(sp, host, key["fingerprint"])
        if cls["state"] == "pinned":
            if self.exec_cfg.get("auth_precheck", True):
                try:
                    res_, detail, cached = self.exec_precheck(req, cls["fingerprint"], res.get("address"))
                except Exception:  # noqa: BLE001 -- a check that fails is "unknown": the human is asked as before
                    res_, detail, cached = "unknown", "internal", False
                self.log("exec_auth_precheck", host_fp=cls["fingerprint"], host=host, port=port,
                         account=sp["user"], result=res_, detail=detail, cached=cached, request_id=req.id,
                         **self._client_fields(req.client))
                if res_ == "rejected":
                    self._exec_unreachable(req, "before_approval", "account_rejected", detail, precheck=res_)
                    return
            with self._lock:
                if req.status != "pending":
                    return
                sp["probe"] = "ready"
            self._assess_and_route(req)
            return
        self.audit("exec_host_checked", req, host_state=cls["state"], presented_fp=key["fingerprint"],
                   pinned_fp=cls["pinned_fp"], same_as=cls["matches"], same_server=sp.get("same_server") or None,
                   same_server_pinned=sp.get("same_server_pinned"))
        self._exec_unpinned_pending(req)

    def _exec_same_server(self, known_lines, host, port, fp):
        """A host this key has not pinned whose server presents a key the login key already pins under other names
        (`same_server_pinned`), or that the server directory has names for: "192.168.1.5 is the same server as
        nas.lan". Names only, for the card: it still asks (a new name is a policy change, design Q13)."""
        here = {host, f"{host}:{port}"}
        pinned = [n for n in sshkey.parse_known_hosts(list(known_lines or [])).get(fp, []) if n not in here]
        servers = getattr(self, "servers", None)
        saved = [n for n in (servers.names(fp) if servers else []) if n not in here and n not in pinned]
        names = (pinned + saved)[:5]
        return {"same_server": names, "same_server_pinned": bool(pinned)} if names else {}

    @property
    def exec_cfg(self):
        return self._exec_cfg

    @exec_cfg.setter
    def exec_cfg(self, cfg):
        self._exec_cfg = cfg
        self._exec_slots = threading.BoundedSemaphore(cfg["max_concurrent"])     # at most this many ssh runs at once
        if hasattr(self, "_exec_prober"):
            self._exec_prober.reconfigure()
        self._cfg_changed_end_root_grants()     # a host grant on remote commands ends with exec (or its client)

    def _exec_state_dir(self):
        """Where a run's private directory goes: beside the audit log (the broker's own state directory)."""
        apath = self._audit._path
        return os.path.join(os.path.dirname(os.path.abspath(apath)), "exec") if apath else None

    def _exec_failed(self, req, label):
        """A remote command that did not run, settled with a label exactly as a failed run is."""
        out = {"exit_code": None, "stdout": "", "stderr": "", "truncated": False, "label": label}
        self.audit("exec_finished", req, exit_code=None, stdout_bytes=0, stderr_bytes=0, truncated=False,
                   label=label, duration_ms=0)
        self._retain_exec_result(req, out)
        return out

    def _exec_remember_why(self, req):
        """None when this unpinned request may also be remembered (pinned on the key), else the reason in words
        for the card. Needs a backend that can write metadata and room in the key's lists. A key with no
        `allowed_hosts` list gets only the `known_hosts` line (a list is never created: that would start
        restricting the key's ordinary ssh signing)."""
        sc = self.cfg["secrets"].get(req.names[0]) or {}
        if not sc.get("ssh"):
            return "this is not an ssh key"
        if "set_meta" not in self.backend.capabilities:
            return "this vault cannot store the change"
        raw = sshhosts_mod.normalize((sc.get("_meta") or {}).get("ssh_hosts"))
        if len(raw.get("known_hosts", [])) >= sshhosts_mod.MAX_KNOWN or (
                raw.get("allowed_hosts") and len(raw["allowed_hosts"]) >= sshhosts_mod.MAX_ALLOWED):
            return "the key's host lists are full"
        return None

    def _exec_choice_problem(self, req, approve, exec_host, confirm_replace):
        """A reason a decision on an unpinned exec request is not acceptable, else None. Called under the lock."""
        if exec_host not in (None, "once", "remember", "replace"):
            return "unknown choice"
        if not approve:
            return "a denial carries no choice" if exec_host is not None else None
        st = req.spec["host_state"]
        if exec_host == "remember" and (st == "changed" or self._exec_remember_why(req) is not None):
            return "remember is not available"
        if exec_host == "replace" and (st != "changed" or confirm_replace is not True
                                       or self._exec_remember_why(req) is not None
                                       or not execprobe_mod.host_allowed(
                                           ((self.cfg["secrets"].get(req.names[0]) or {}).get("ssh_hosts") or {}).get("allowed"),
                                           req.spec["host"])):
            return "replace needs a changed key, its confirmation, a writable policy and a host the key still allows"
        return None

    def _exec_name_server(self, req, address):
        """"Approve and remember" also names the server in the directory (labels only): the HOST under the key the
        broker's own probe saw, with the address it connected to (observed, not suggested). A rekey moves the name."""
        servers, sp = getattr(self, "servers", None), req.spec
        if servers is None or serverdir_mod.clean_name(sp["host"]) is None:
            return
        name = serverdir_mod.clean_name(sp["host"])
        if req.exec_choice == "replace" and any(k != sp["presented_fp"] for k in servers.keys_for(name)) \
                and req.exec_channel in serverdir_mod.CHANNELS:
            servers.replace(name, sp["presented_fp"], req.approver, req.exec_channel,
                            key_type=sp.get("presented_type"), request_id=req.id, address=address,
                            address_from="observed")     # the address too: save() below finds the name and stops (N6)
        servers.save(sp["presented_fp"], name, req.approver, req.exec_channel, key_type=sp.get("presented_type"),
                     address=address, address_from="observed", source="exec", request_id=req.id)

    def _remember_host(self, name, host, port, presented, user, replace=False, expect_fp=None):
        """Pin `presented` ({"key": "type base64", "fingerprint"}) for `host`:`port` on credential `name` and allow
        the host name, in the key's `ssh_hosts` metadata: read, change and write under the config lock, vault
        first (the same path as _persist_ssh_hosts), memory after. `replace` drops the existing line for this
        host and port first, and only when the line being replaced is still the one the human saw (`expect_fp`).
        Never duplicates a line. Returns (the new `ssh_hosts` metadata or None when nothing had to change, the
        fingerprints that were pinned for this host and port before); raises ValueError for a refusal, BackendError
        or OSError when the vault write fails (the old metadata is then untouched)."""
        with self._cfg_lock:
            sc = self.cfg["secrets"][name]
            raw = sshhosts_mod.normalize((sc.get("_meta") or {}).get("ssh_hosts"))
            known, allowed = list(raw.get("known_hosts", [])), list(raw.get("allowed_hosts", []))
            have = sshkey.known_host_lines(known, host, port)
            old_fps = sorted(sshkey.parse_known_hosts(have))
            if replace:
                if expect_fp not in old_fps:
                    raise ValueError("the pinned key changed since the card was shown")
                known = execprobe_mod.drop_pin(known, host, port)
                have = []
            want = execprobe_mod.pin_line(host, port, presented["key"])
            if have and want not in have:
                raise ValueError("another key is pinned for this host and port")     # a rekey raced a plain remember
            if want not in have:
                known.append(want)
            if replace:                                 # a changed host is allowed by definition: never add, and refuse
                if allowed and host not in allowed:     # if the list was edited between the card and the click
                    raise ValueError("the host is no longer allowed on this key")
            elif allowed and host not in allowed:       # only a list that already exists grows; none is ever created
                allowed.append(host)
            if len(known) > sshhosts_mod.MAX_KNOWN or len(allowed) > sshhosts_mod.MAX_ALLOWED:
                raise ValueError("the key's host lists are full")
            new = {"known_hosts": known}
            if allowed:
                new["allowed_hosts"] = allowed
            if raw.get("allow_forwarded"):
                new["allow_forwarded"] = True
            if new == raw:
                return None, old_fps
            parsed = Broker._ssh_hosts(new)
            self._persist_ssh_hosts(name, new, user)
            sc["ssh_hosts"] = parsed
        return new, old_fps

    def _exec_run(self, req):
        """Run the approved remote command and return the wire result {"exit_code", "stdout", "stderr",
        "truncated", "label"}. Runs on the release thread (a human's approval or a policy release, never the
        thread answering the agent). The key is read from the vault only here, held in memory and handed to
        ssh-add on a pipe (execrun.py); the pinned host is checked again against the live catalog, since the
        policy may have changed since the request was made."""
        name, sp, cfg = req.names[0], req.spec, self.exec_cfg
        sc = self.cfg["secrets"].get(name)
        if sc is None or not sc.get("ssh"):
            raise BackendError(f"{name} is no longer an ssh key in the vault catalog")
        raw = ((sc.get("_meta") or {}).get("ssh_hosts") or {}).get("known_hosts") or []
        pinned = (sshkey.known_host_lines(raw, sp["host"], sp["port"])
                  if execprobe_mod.host_allowed((sc.get("ssh_hosts") or {}).get("allowed"), sp["host"]) else [])
        connect_ip = None
        if sp.get("host_state"):
            # A host the key does not fully pin: only after a human chose, and only the key shown on the card
            if req.exec_choice is None or not exec_mod.host_fields_ok(sp):
                raise BackendError("an unpinned host needs a person's decision")
            presented = {"key": sp["presented_key"], "fingerprint": sp["presented_fp"]}
            pinned = [execprobe_mod.pin_line(sp["host"], sp["port"], sp["presented_key"])]
            try:                        # connect to an address the guard allows NOW (DNS may have moved since the probe)
                addrs = self.dest_guard.resolve(sp["host"], sp["port"])
            except OSError:
                addrs = []
            if not addrs:               # before anything is saved: a host that cannot be reached is not remembered
                return self._exec_after_approval(req, self._exec_failed(req, "connect_failed"))
            connect_ip = sp.get("probe_address") if sp.get("probe_address") in addrs else addrs[0]
            if req.exec_choice in ("remember", "replace"):
                replace = req.exec_choice == "replace"
                try:
                    changed, removed = self._remember_host(name, sp["host"], sp["port"], presented, req.approver,
                                                           replace=replace, expect_fp=sp.get("pinned_fp"))
                except (ValueError, OSError, KeyError, BackendError):
                    self.audit("exec_host_remember_failed", req, host=sp["host"], port=sp["port"], choice=req.exec_choice)
                    raise BackendError("the host could not be saved to the key's policy") from None
                self.audit("exec_host_replaced" if replace else "exec_host_remembered", req, host=sp["host"],
                           port=sp["port"], fingerprint=sp["presented_fp"],
                           replaced_fingerprint=",".join(removed) if replace else None,
                           approver=req.approver, channel=req.exec_channel, changed=changed is not None)
                self._exec_name_server(req, connect_ip)
        with self._exec_slots:
            (var, ref), = sc["vars"].items()
            pem = self.backend.get(ref["item"], ref.get("field") or "auto")
            self.audit("secret_read", req, secret=name, vars=[var])
            try:
                text = structured.get(pem, ref["key"]) if ref.get("key") else pem
                if sshkey.public_line(sshkey.load_private(text)) != sc["ssh_public_key"]:
                    raise BackendError(f"{name}: the vault key no longer matches ssh_public_key")
            except (sshkey.SshKeyError, structured.StructuredError) as e:
                raise BackendError(f"{name}: {e}") from None
            masker = masking.Masker((text,))
            self.audit("exec_started", req)
            res = execrun_mod.run(sp, (text if text.endswith("\n") else text + "\n").encode(), pinned, cfg,
                                  masker.mask, workdir_base=self._exec_state_dir(), connect_ip=connect_ip)
        del text, pem
        out = {k: res[k] for k in ("exit_code", "stdout", "stderr", "truncated", "label")}
        self.audit("exec_finished", req, exit_code=res["exit_code"], stdout_bytes=len(res["stdout"].encode()),
                   stderr_bytes=len(res["stderr"].encode()), truncated=res["truncated"], label=res["label"],
                   duration_ms=res["duration_ms"])
        self._retain_exec_result(req, out)
        return self._exec_after_approval(req, out)

    def _exec_after_approval(self, req, out):
        """A run that failed before the command started because of the server (no answer, the account refused, the
        host key changed since the check, no ssh): the same `unreachable` answer, stage after_approval. Not a
        denial; the approver is not asked again; a refused account also updates the pre-check cache, so the next
        request for it is answered before anyone is asked. Command failures (timeout, output_cap, internal) stay."""
        reason = exec_mod.RUN_REASON.get(out.get("label"))
        if reason is None:
            return out
        if reason == "account_refused" and req.spec.get("host_fp"):
            sc = self.cfg["secrets"].get(req.names[0]) or {}
            try:
                key_fp = sshkey.fingerprint(sshkey.blob_from_line(sc["ssh_public_key"]))
                self._precheck_remember((req.spec["host_fp"], req.spec["port"], req.spec["user"], key_fp), "rejected")
            except (KeyError, sshkey.SshKeyError):
                pass
        return self._exec_unreachable(req, "after_approval", reason, out.get("label"))

    def _ssh_ask(self, req):
        """True for an ssh signature request for a key whose `ssh_agent` is `ask`."""
        if req.mode != "ssh_sign" or len(req.names) != 1:
            return False
        return (self.cfg["secrets"].get(req.names[0]) or {}).get("ssh_agent") == "ask"

    def _exec_assess(self, req, notes):
        """The risk of a remote command: LOW with no model call for a plain command on the read-only table
        (execmode.classify); everything else is the risk model's call with the credential's guidance, and
        no verdict means high. The classification reason leads the reasons shown to the approver."""
        cls = exec_mod.classify(req.spec, {**self.exec_cfg, "readonly": self.exec_readonly_entries()})
        if cls["level"] == "low":
            return {"level": "low", "model": None, "reasons": [cls["reason"]],
                    "summary": riskmodel_mod.deterministic_summary("exec", req.names, req.spec),
                    "summary_model": None, "summary_source": "deterministic", "summary_reason": None,
                    "summary_rule": None}
        a = risk_mod.assess("exec", req.names, req.spec, self.summarizer, guidance=notes or None)
        a["reasons"] = [cls["reason"]] + list(a["reasons"])
        return a

    @staticmethod
    def _ssh_host(data, binds, claimed, sc, overflow=False):
        """Server identity for a login signature, and the key's allowed_hosts policy.

        Two independent sources: the session-bind chain the agent connection
        carried (verified here; only the LAST bind is this login's own session),
        and the host key inside host-bound login data. Returns the host dict (None
        for non-login data); raises SshRefused."""
        claimed = claimed if isinstance(claimed, str) and _CLAIM_RE.fullmatch(claimed) else None
        policy = sc.get("ssh_hosts") or {}
        allowed, known = policy.get("allowed"), policy.get("known") or {}
        ua = sshkey.parse_userauth(data)
        sid = sshkey.userauth_session_id(data)
        if sid is None:
            # commit signing and other non-login data carry no server to verify
            if allowed:
                raise SshRefused("this key may only sign logins to approved servers", "host_unverified",
                                 claimed_dest=claimed)
            return None
        # Any bind sent that cannot be verified (bad link, malformed, too many) means
        # forwarding cannot be ruled out: never fall back to the login data's host key.
        invalid = overflow is True or (binds is not None and not isinstance(binds, list))
        binds = binds if isinstance(binds, list) else []
        hops = []
        if len(binds) > sshkey.MAX_BINDS:
            invalid = True
        else:
            for b in binds:
                try:
                    hk, bsid, sig = (base64.b64decode(b[k], validate=True)
                                     for k in ("hostkey_b64", "session_id_b64", "sig_b64"))
                    fp, ktype = sshkey.verify_bind(hk, bsid, sig)
                except (sshkey.SshKeyError, KeyError, TypeError, ValueError, binascii.Error):
                    invalid = True
                    break
                hops.append({"sid": bsid, "fp": fp, "type": ktype, "forwarding": b.get("forwarding") is True,
                             "names": known.get(fp, [])})
        if invalid:
            hops = []
        if invalid and allowed:
            raise SshRefused("this key may only sign logins to approved servers, and this connection "
                             "sent an invalid session bind", "bind_invalid", claimed_dest=claimed)
        host = {"bound": False, "claimed": claimed, "hops": [], "forwarding": False,
                "chain_mismatch": False, "bind_invalid": invalid}
        if hops:
            if hops[-1]["sid"] == sid:
                host.update(bound=True, hops=[{k: v for k, v in h.items() if k != "sid"} for h in hops],
                            forwarding=any(h["forwarding"] for h in hops))
            elif any(h["sid"] == sid for h in hops):
                host["chain_mismatch"] = True   # the bind is for an earlier hop, not this login
            else:
                raise SshRefused("the server identity bound to this connection is for a different "
                                 "ssh session than the one being signed", "session_mismatch",
                                 claimed_dest=claimed, host_fp=hops[-1]["fp"])
        signed = None
        if ua and ua["hostkey"]:
            signed = (sshkey.fingerprint(ua["hostkey"]), sshkey._blob_type(ua["hostkey"]))
        if host["bound"] and signed and signed[0] != host["hops"][-1]["fp"]:
            raise SshRefused("the server host key in the login data differs from the one bound "
                             "to this connection", "host_conflict", claimed_dest=claimed,
                             host_fp=host["hops"][-1]["fp"])
        if host["bound"]:
            last = host["hops"][-1]
            host.update(fp=last["fp"], type=last["type"], names=last["names"])
        elif signed and not invalid and not binds:
            host.update(fp=signed[0], type=signed[1], names=known.get(signed[0], []))
        if allowed:
            def ok(fp, names):
                return fp in allowed or any(n in allowed for n in names)
            if not host.get("fp") or host["chain_mismatch"]:
                raise SshRefused("this key may only sign logins to approved servers, and this "
                                 "connection did not prove which server it is (OpenSSH 8.9+ does)",
                                 "host_unverified", claimed_dest=claimed)
            if host["forwarding"] and not policy.get("allow_forwarded"):
                raise SshRefused("this key may not be used through agent forwarding", "host_forwarded",
                                 claimed_dest=claimed, host_fp=host["fp"])
            if not ok(host["fp"], host["names"]) or (
                    host["forwarding"] and not all(ok(h["fp"], h["names"]) for h in host["hops"])):
                raise SshRefused("this key is not approved for that server", "host_not_allowed",
                                 claimed_dest=claimed, host_fp=host["fp"], host_type=host["type"])
        return host

    def _ssh_host_names(self, host, suggested):
        """Labels from the server directory on an ssh_sign host dict (never authority: `names` stays the key's own
        pinned known_hosts names, which is all a policy reads). `suggested` is the name `asb ssh-agent hint` matched
        to this host key (sent only for the verified final hop)."""
        host["suggested"] = suggested if isinstance(suggested, str) and _CLAIM_RE.fullmatch(suggested) else None
        servers = getattr(self, "servers", None)
        if servers is None:
            return
        for h in host.get("hops") or []:
            h["saved"] = [n for n in servers.names(h["fp"]) if n not in (h.get("names") or [])]
        if host.get("fp"):
            host["saved"] = [n for n in servers.names(host["fp"]) if n not in (host.get("names") or [])]
            naming = serverdir_mod.resolve(host, servers, host["suggested"] or host.get("claimed"), self._pinned_fps)
            host["mismatch"] = naming["mismatch"]
        machines = getattr(self, "machines", None)
        if machines is not None:
            # a verified server is named by its host key or the names tied to it; with no verified key, only the
            # destination the client claimed is there to look up (the headline keeps saying it is unverified)
            addrs = (list(host.get("names") or []) + list(host.get("saved") or []) if host.get("fp") else
                     [serverdir_mod.dest_host(x) for x in (host.get("suggested"), host.get("claimed")) if x])
            # S1: an unverified claimed destination gets no name from the machine list (it would lend an
            # approver-chosen name to an agent's claim), and a verified key that differs from the listed ones is a
            # mismatch, never a name
            m = machines.first_name(addrs, fp=host.get("fp")) if host.get("fp") else None
            if m:
                host["machine"] = m
            mm = machines.first_mismatch(addrs, fp=host.get("fp")) if host.get("fp") else None
            if mm:
                host["machine_mismatch"] = mm

    def _hosts_problem(self, hosts):
        """ValueError (fixed text, nothing echoed) when a host in a credential an agent asks to have
        created or stored is not an acceptable destination: loopback, link-local, an address of
        this host, a metadata or dotless name, a non-canonical IP form."""
        for h in hosts:
            why = self.dest_guard.entry_problem(h, from_store=True)
            if why:
                raise ValueError(why)

    def _validate_http(self, names, spec):
        # The agent's own text first: control characters and whitespace where they do not belong are
        # refused with a generic sentence (never echoed), so an approval card shows what will be sent.
        u = httpcheck.check_url_template(spec["url"])
        httpcheck.check_headers_template(spec["headers"], u, (self._proxy_secret_header,))
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("bad url")
        # every credential in the call must allow the host (a combined call sends all of them there); the
        # refusal names the ones that do not, so the agent knows which credential's hosts to ask about
        blocked = [n for n in names
                   if u.hostname not in destguard.host_parts(self.cfg["secrets"][n].get("allowed_hosts") or [])]
        if blocked or not names:
            raise PermissionError(_host_refusal(u.hostname, blocked or names, len(names)))
        port = u.port or (443 if u.scheme == "https" else 80)
        entries = self._dest_entries(names)
        if not self.dest_guard.port_ok(entries, u.hostname, port):
            raise PermissionError("that port is not allowed for this host (a host:port entry in allowed_hosts "
                                  "allows only that port, and an IP address needs an explicit host:port entry)")
        if self.dest_guard.host_refused(u.hostname):
            raise PermissionError(_host_refusal(u.hostname, names, len(names)))   # same as any other
        if spec.get("body_b64") is not None:
            try:
                base64.b64decode(spec["body_b64"], validate=True)
            except (binascii.Error, ValueError):
                raise ValueError("body_b64 is not valid base64")
            if spec.get("body") is not None:
                raise ValueError("send body or body_b64, not both")
        known = {v for n in names for v in self.cfg["secrets"][n]["vars"]}
        internal = {v for n in names for v in oauth2_mod.internal_vars(self.cfg["secrets"][n])}
        for text in [spec["url"], spec.get("body") or ""] + list(spec["headers"].values()):
            for var in _placeholders(text):
                if var in internal:
                    raise ValueError(f"placeholder {var} is used only by the broker (an oauth2 credential's "
                                     "client secret or refresh token)")
                if var not in known:
                    raise ValueError(f"placeholder {httpcheck.clip(var, 60)} not provided by requested secrets")

    def _approve_url(self, req):
        """The request's page on the approval site (the link every notification carries)."""
        return f"{self.cfg['approve_base_url'].rstrip('/')}/a/{req.nonce}"

    def _what(self, req):
        """The one-line (ssh_sign: multi-line) target text of a request, as notifications show it."""
        if req.mode == "http":
            what = f"{req.spec['method']} {req.spec['url']}"
            if req.spec.get("store_as"):
                what += f" ({_store_as_text(req.spec['store_as'])})"
            return what + f" ({downloads_mod.MARK})" if req.spec.get("download") else what
        elif req.mode == "store":
            sp = req.spec
            if sp.get("hosts_after") is not None:
                return f"change allowed hosts of {req.names[0]}{_host_change_text(sp)}"
            if sp.get("tls_change") is not None:
                return tlspin_mod.what(req.names[0], sp["tls_change"])
            else:
                return (f"{sp['op']} credential: item {sp['item']!r} field {sp['field']}"
                        f"{' key ' + sp['key'] if sp.get('key') else ''}"
                        f"{', variables ' + ', '.join(sorted(sp['vars'])) if sp.get('vars') else ''} "
                        f"({sp['value_bytes']} bytes, value not shown)")
        elif req.mode == "guidance":
            k = len(req.names)
            return f"Guidance change proposed for {k} credential{'' if k == 1 else 's'}"
        elif req.mode == "rules":
            return f"Policy change proposed: {rulesprop_mod.summary(req.spec['entries'])}"
        elif req.mode == "credential":
            return (f"Credential replacement requested: {req.names[0]}" if req.spec.get("replace")
                    else f"WebSocket setup change requested: {req.names[0]}" if req.spec.get("ws_change")
                    else f"OAuth sign-in requested: {req.names[0]}" if req.spec.get("kind") == "oauth2"
                    else f"Credential requested: {req.names[0]}")
        elif req.mode == "plan":
            k = len(req.spec["rules"])
            return (f"Plan requested: {req.client['name']}, {k} rule{'' if k == 1 else 's'}: "
                    f"{', '.join(req.names)}")
        elif req.mode == "session":
            sp = req.spec
            if sp.get("kind") == "ws":
                return (f"WebSocket session requested: {req.names[0]} on {', '.join(sp['hosts'])} "
                        f"({sp['scheme']}), {sessions_mod._fmt_ttl(sp['ttl_s'])}, up to {sp['max_calls']} frames")
            else:
                return (f"HTTP session requested: {req.names[0]} on {', '.join(sp['hosts'])} "
                        f"({', '.join(sp['methods'])}), {sessions_mod._fmt_ttl(sp['ttl_s'])}, up to {sp['max_calls']} calls")
        elif req.mode == "sudo":
            return sudo_mod.push_text(req.spec, getattr(req, "peer_name", None))
        elif req.mode == "ws_message":
            return ws_mod.held_what(req.spec, req.names[0])
        elif req.mode == "exec":
            return exec_mod.push_text(req.spec)
        elif req.mode == "ssh_sign":
            return "\n".join([req.spec["ssh"].get("headline") or req.spec["ssh"]["text"],
                              f"SSH key {req.spec['fingerprint']}: {req.spec['ssh']['text']}"]
                             + sshkey.host_lines(req.spec.get("host")))
        else:
            return "run: " + " ".join(req.spec.get("argv") or [])[:200]

    def _push(self, req):
        # Under YOLO mode's gate: turning it on (which then approves what is already waiting) cannot fall between
        # the check below and this request becoming visible as waiting, so it is approved exactly once, or asked.
        with self.yolo.gate:
            self._push_gated(req)

    def _push_gated(self, req):
        if self._yolo_take(req):        # YOLO mode is on: approved without asking (still rated and audited)
            return
        req.routing = False             # it goes to the human now: its card may show
        url = self._approve_url(req)
        what = self._what(req)
        head = f"{req.summary} (unverified)\n" if req.summary and req.mode != "ssh_sign" else ""
        if req.mode == "ssh_sign":      # the summary IS the headline (built by code, not a model): lead with it once
            msg_lead, what = what.split("\n", 1)[0] + "\n", what.split("\n", 1)[1]
        else:
            msg_lead = ""
        why = f"\nWhy: {'; '.join(req.risk['reasons'][:3])}" if req.risk and req.risk["reasons"] else ""
        msg = f"{msg_lead}{head}{', '.join(req.names)} from {req.source}\n{what}{why}"
        title = f"Secret request [{req.risk['level'].upper()}]" if req.risk else "Secret request"
        if req.mode == "guidance":      # names only: no proposal text, no model-written summary
            msg = f"{what}\nFrom {req.source}. Review each entry on the approval page."
            title = "Guidance proposal [HIGH]"
        elif req.mode == "rules":       # counts only: no rule, entry or note text
            msg = f"{what}\nFrom {req.source}. Review each entry on the approval page."
            title = "Policy proposal [HIGH]"
        elif req.mode == "credential":  # name only: no purpose (untrusted agent text), never a value
            msg = f"{what}\nFrom {req.source}. Open the approval page to enter the value or deny."
            title = ("Credential replacement requested [HIGH]" if req.spec.get("replace")
                     else "WebSocket setup change requested [HIGH]" if req.spec.get("ws_change")
                     else "OAuth sign-in requested [HIGH]" if req.spec.get("kind") == "oauth2"
                     else "Credential requested [HIGH]")
        elif req.mode == "plan":        # names only: never the task, description or any rule text
            msg = f"{what}\nOpen the approval page to read the plan and approve or deny it."
            title = "Plan requested"
        elif req.mode == "exec" and req.spec.get("host_state"):     # host and port, never the fingerprint; no buttons
            msg = f"{what}\n{head}From {req.source}. Open the approval page to compare the host key and approve or deny."
            title = ("Remote command: host key CHANGED [HIGH]" if req.spec["host_state"] == "changed"
                     else "Remote command on an unpinned host [HIGH]")
        elif req.mode == "sudo":        # the command is the point; the card has the rest. No buttons below.
            msg = f"{what}\n{head}From {req.source}. Open the approval page to read it and approve or deny."
            title = "Root command requested [HIGH]"
        elif req.mode == "ws_message":  # the type only: the message itself is on the approval page. No buttons below.
            msg = (f"{what}\nFrom {req.client['name']}. Open the approval page to read the whole message and send it "
                   "or deny it.")
            title = "WebSocket message waiting"
        elif req.mode == "session":     # no purpose (untrusted agent text); the card has everything
            msg = (f"{what}\nFrom {req.source}. Approve opens it with these limits; "
                   "open the approval page to shorten them.")
            title = ("WebSocket session requested [HIGH]" if req.spec.get("kind") == "ws"
                     else "HTTP session requested [HIGH]")
        # the quick prompt (quickprompt): a notification never approves a kind it cannot show in full, but denies it
        approvable = quick_mod.token_may_approve(req) and not quick_mod.identity_warning(self, req)
        mins = self.grant_prefs.minutes(self.cfg.get("allowed_user"), self.grant_durations())
        facts = prompt_mod.facts(req, mins)
        req.notify_grant = self._notify_grant(req, mins) if approvable else None
        n = notify_mod.make_notification(
            rid=req.id, tag=f"secret-{req.id[:8]}", title=title, text=msg, names=req.names,
            risk=req.risk["level"] if req.risk and req.mode != "plan" else None, url=url,
            source=req.source if req.mode != "plan" else req.client["name"],
            summary=req.summary, expires_at=req.expires, transport=self.notifier,
            default_policy=self.action_policy, facts=facts,
            grant_minutes=req.notify_grant[1] if req.notify_grant else None,
            approvable=approvable, entry=quick_mod.needs_value(req))
        # Not `approvable`: no Approve button on any transport, and the token cannot approve (decide_via); only the
        # dashboard, the link page or an approver app that shows the whole review can. Deny stays where the policy
        # allows it. The approver apps decide through `approver_api.decide` and show their own quick prompt
        # (approver_api.quick_view).
        req.notification = n
        # The token is shared by every transport, so what it may do is the UNION
        # of the actions offered anywhere (per-transport narrowing is not tracked).
        # A token that may make the timed approval may also approve just once (less than it may already do): an
        # older service worker or a hand-made call may send `approve` where the quick prompt shows "Allow for N min".
        offered = {a.id for a in n.actions} | ({"approve"} if any(a.id == "grant" for a in n.actions) else set())
        req.offered = frozenset(offered) if n.action_token else frozenset()
        if n.action_token:                          # only its hash is kept
            req.action_hash = hashlib.sha256(n.action_token.encode()).digest()
        # Sends never run on the request thread: the agent's create call returns at the same
        # speed whether anything is held, sent at once, or slow (see _notify_job).
        held = self._presence_hold_set(req)
        if held:
            self._hold(req, n, held)
        else:
            req._notify_state = "queued"
            self._notify_submit(lambda: self._notify_job(req, n, None))

    # -- asynchronous dispatch ------------------------------------------------
    NOTIFY_WORKERS = 8

    def _notify_submit(self, job):
        with self._nq_cv:
            self._nq_pending += 1
            start = self._nq_threads < self.NOTIFY_WORKERS
            if start:
                self._nq_threads += 1
        self._nq.put(job)
        if start:
            threading.Thread(target=self._notify_worker, daemon=True).start()

    def _notify_worker(self):
        while True:
            job = self._nq.get()
            try:
                job()
            except Exception:           # noqa: BLE001 -- never raises
                pass
            finally:
                with self._nq_cv:
                    self._nq_pending -= 1
                    self._nq_cv.notify_all()

    def flush_notifications(self, timeout=10.0):
        """Wait until every queued notification send has finished (tests, shutdown).
        True if the queue drained within `timeout`."""
        end = time.time() + timeout
        with self._nq_cv:
            while self._nq_pending:
                left = end - time.time()
                if left <= 0:
                    return False
                self._nq_cv.wait(left)
        return True

    def _notify_job(self, req, n, rest):
        """Send `n` now: to every transport (rest None) or just `rest` (the others are held).
        Runs on a worker. Nothing is sent for a request that settled while queued."""
        try:
            with self._held_lock:
                if req.status != "pending":
                    req._notify_state = "done"
                    req._resolve_after = None   # never sent: nothing to resolve
                    return
                req._notify_state = "sending"
            ok = True
            try:
                if rest is None:
                    self.notifier.send(n)
                else:
                    notify_mod.send_to(rest, n, getattr(self.notifier, "on_undelivered", None))
            except Exception as e:      # noqa: BLE001
                ok, err = False, e
            if ok:
                # path: how the notification went out. "immediate": nothing was held (nobody present, presence
                # off, or a short-lived request); "not_held": only the transports presence does not hold
                # (the held ones follow as notify_released + notified path=released).
                self.audit("notified", req, path="immediate" if rest is None else "not_held")
            elif rest is None:          # nothing delivered and nothing held: fail like a sync send
                self._fail_notify(req, err)
        finally:
            sent_to = ...
            with self._held_lock:
                req._notify_state = "done"
                later = req._resolve_after
                req._resolve_after = None
                if later:
                    sent_to = getattr(req, "_sent_to", None)
                    if sent_to is not None and (req._held_sending or req._held_resolved_status == later):
                        in_flight = req._held_leaves or ()
                        sent_to = [t for t in sent_to if all(t is not x for x in in_flight)]
            if later and sent_to != []:         # settled while the send was in flight
                self._call_resolved(req, later, sent_to=sent_to)

    def _fail_notify(self, req, err):
        with self._lock:                # same claim a decision makes: one of the two wins
            if req.status != "pending":
                return
            req.status = "deciding"
            req.action_hash = None
        self._finish(req, "failed", error="could not notify")

    # -- presence: hold push notifications only while a device shows the request -------------
    # Presence alone is not enough: an app may report its user present while a Focus hides its banners, and
    # Apple's push is then the only thing that could reach them. So presence (a visible approval page, or an
    # approver app that is long-polling and whose user is at the computer) only starts a short wait, `ack_s`,
    # for a display ack: a device confirming that it shows this very request, and that it can be seen (an
    # on-screen page, a banner with no Focus in the way, or one that breaks through Focus). With such an ack
    # the notification stays held while that device stays present, up to `fallback_s` after the request was
    # created; without one it is sent when the wait ends (or at once, when every present device has said it
    # cannot alert). Every request is treated alike (SSH signing and high risk included).
    MAX_ACKED = 512

    def _eligible_tabs(self, user):
        """Present tabs whose presence may hold a notification: approval pages, and app devices that are
        long-polling the feed right now. An app that is not polling never holds anything."""
        tabs = self.presence.present_tabs(user)
        app = self.approver
        return {t for t in tabs if not t.startswith(presence_mod.APP_TAB_PREFIX)
                or (app is not None and app.feed.polling(t))}

    def _presence_hold_set(self, req):
        """The leaf transports to hold for this request ([] = send everything now)."""
        pc = self.presence_cfg
        if not pc["enabled"] or not pc["transports"]:
            return []
        fb = pc["fallback_s"]
        if fb is not None and req.expires - self.presence_clock() < fb + presence_mod.MIN_LIFE_MARGIN_S:
            return []           # would expire (nearly) before the fallback could fire
        if not self._eligible_tabs(self.cfg.get("allowed_user")):
            return []
        return [t for t in notify_mod.leaves(self.notifier)
                if notify_mod.transport_type(t) in pc["transports"]]

    @staticmethod
    def _ack_device(tab, device):
        return device if tab.startswith(presence_mod.APP_TAB_PREFIX) and device else (
            "app" if tab.startswith(presence_mod.APP_TAB_PREFIX) else "page")

    def _hold(self, req, n, held):
        rest = [t for t in notify_mod.leaves(self.notifier) if all(t is not h for h in held)]
        req._sent_to = list(rest)
        eligible = self._eligible_tabs(self.cfg.get("allowed_user"))
        with self._held_lock:
            # a page may have shown the card (and acked it) while the request was still being assessed
            early = [(tab, a, d) for tab, (a, d) in (self._acks.get(req.id) or {}).items()
                     if tab in eligible and a in presence_mod.ALERTS_THAT_HOLD]
            acked = early[0] if early else None
            self._held[req.id] = {"req": req, "n": n, "leaves": list(held), "created": req.created,
                                  "deadline": self.presence_clock() + self.presence_cfg["ack_s"],
                                  "acked": None, "acked_app": False, "refused": set()}
            if acked:
                self._set_acked_locked(self._held[req.id], acked[0])
        kinds = sorted({notify_mod.transport_type(t) or "?" for t in held})
        self.audit("notify_held", req, transports=kinds,
                   reason="display_ack" if acked else "awaiting_display_ack", ack_s=self.presence_cfg["ack_s"],
                   present=sorted({self._ack_device(t, None) for t in eligible}))
        if acked:
            self.audit("notify_display_ack", req, device=self._ack_device(acked[0], acked[2]), alert=acked[1],
                       outcome="holding")
        self._presence_start()
        if rest:
            req._notify_state = "queued"
            self._notify_submit(lambda: self._notify_job(req, n, rest))

    def display_ack(self, user, rid, tab, alert, device=None):
        """A device says it shows request `rid` (`alert`: presence.ALERTS). True when the request's notification
        is now held for that device. An ack that comes before the hold is kept for `_hold` to find; one for an
        unknown or settled request is ignored. Audited only when it changes something.

        A later ack can only weaken a hold: when the device holding it says it can no longer alert (`silenced`,
        `unknown`), the hold passes to another present device that acked, or the notification is sent at once.
        Any send this causes runs on the notification workers, never on the caller's (HTTP) thread."""
        if not self.presence_cfg["enabled"] or alert not in presence_mod.ALERTS:
            return False
        req = self._by_id.get(rid) if isinstance(rid, str) else None
        if req is None or req.status != "pending" or (user is not None and user != self.cfg.get("allowed_user")):
            return False
        eligible = self._eligible_tabs(self.cfg.get("allowed_user"))
        can_alert = alert in presence_mod.ALERTS_THAT_HOLD
        present = tab in eligible
        good = can_alert and present
        release = False
        outcome = None                  # what to audit: None (nothing changed), "holding", "ignored", "dropped"
        with self._held_lock:
            acks = self._acks.get(rid)
            if acks is None:
                while len(self._acks) >= self.MAX_ACKED:
                    self._acks.popitem(last=False)
                acks = self._acks[rid] = {}
            if tab not in acks and len(acks) >= presence_mod.Presence.MAX_TABS:
                return False
            changed = acks.get(tab, (None,))[0] != alert
            acks[tab] = (alert, device)
            h = self._held.get(rid)
            if h is None:
                return False
            if h["acked"] is not None and h["acked"] != tab:
                return good             # another device holds it; this ack only waits in _acks
            if h["acked"] == tab:
                if can_alert:
                    return True         # the holding device confirms again
                # the holding device can no longer alert: hand over, or send now
                h["acked"] = None
                h["refused"].add(tab)
                other = self._good_ack_locked(rid, eligible, exclude=tab)
                if other is not None:
                    self._set_acked_locked(h, other)
                else:
                    release = True
                outcome = "dropped"
            elif good:
                self._set_acked_locked(h, tab)
                h["refused"].discard(tab)
                outcome = "holding"
            elif not can_alert:
                if tab not in h["refused"]:
                    h["refused"].add(tab)
                    outcome = "ignored"
                    release = not (eligible - h["refused"])
            elif changed:               # it can alert but is not present (yet): the tick looks again
                outcome = "ignored"
        if outcome is not None:
            why = {} if outcome == "holding" else {"why": alert if not can_alert else "not_present"}
            self.audit("notify_display_ack", req, device=self._ack_device(tab, device), alert=alert,
                       outcome=outcome, **why)
        if release:                     # every device present has said it cannot alert: send now, off this thread
            self._notify_submit(lambda: self._release_held(req, "no_device_can_alert"))
        return good

    def _good_ack_locked(self, rid, eligible, exclude=None, pages_only=False):
        """A present tab (not `exclude`) whose ack for `rid` can alert, or None; a page before an app (a page
        shows the request on screen, an app only infers its banner is seen). Call with _held_lock held."""
        found = None
        for tab, (alert, _) in (self._acks.get(rid) or {}).items():
            if tab != exclude and tab in eligible and alert in presence_mod.ALERTS_THAT_HOLD:
                if not tab.startswith(presence_mod.APP_TAB_PREFIX):
                    return tab
                if found is None and not pages_only:
                    found = tab
        return found

    def _set_acked_locked(self, h, tab):
        h["acked"] = tab
        h["acked_app"] = tab.startswith(presence_mod.APP_TAB_PREFIX)

    def _reack(self, rid, h, eligible):
        """Nobody (still) holds it: hand the hold to a present device that acked it, if any."""
        with self._held_lock:
            tab = self._good_ack_locked(rid, eligible)
            if tab is None:
                return False
            self._set_acked_locked(h, tab)
            h["refused"].discard(tab)
            return True

    def _presence_start(self):
        if not self._presence_autostart or self._presence_thread is not None:
            return
        with self._held_lock:
            if self._presence_thread is not None:
                return
            self._presence_thread = threading.Thread(target=self._presence_loop, daemon=True)
        self._presence_thread.start()

    def _presence_loop(self):
        while True:
            time.sleep(self.presence_tick_s)
            self.presence_tick()

    def presence_tick(self):
        """Release or drop held notifications. Never raises."""
        try:
            with self._held_lock:
                items = list(self._held.values())
            if not items:
                return
            now = self.presence_clock()
            eligible = self._eligible_tabs(self.cfg.get("allowed_user"))
            fb = self.presence_cfg["fallback_s"]
            app_cap = self.presence_cfg["app_hold_s"]
            for h in items:
                try:
                    req = h["req"]
                    if req.status == "deciding":
                        continue
                    if req.status != "pending" or now > req.expires:
                        self._drop_held(req, req.status if req.status != "pending" else "expired")
                    elif h["acked"] is None:            # still waiting for a display ack
                        if self._reack(req.id, h, eligible):
                            continue                    # a device that acked before it was eligible now is
                        if not eligible - h["refused"]:
                            self._release_held(req, "presence_lapsed")
                        elif now >= h["deadline"]:
                            self._release_held(req, "no_display_ack")
                    elif h["acked"] not in eligible and not self._reack(req.id, h, eligible):
                        self._release_held(req, "presence_lapsed")     # the device that showed it is gone
                    elif fb is not None and now - h["created"] >= fb:
                        self._release_held(req, "fallback")
                    elif h.get("acked_app") and app_cap is not None and now - h["created"] >= app_cap:
                        # an app's "breaks through Focus" is inferred from its settings, not seen: hold only
                        # briefly, unless a page also shows the request
                        with self._held_lock:
                            page = self._good_ack_locked(req.id, eligible, pages_only=True)
                            if page is not None:
                                self._set_acked_locked(h, page)
                        if page is None:
                            self._release_held(req, "app_hold")
                except Exception:       # noqa: BLE001 -- one request must not stop the others
                    pass
        except Exception:               # noqa: BLE001
            pass

    def _drop_held(self, req, outcome):
        """The request settled while held: forget the notification, never send it late."""
        with self._held_lock:
            h = self._held.pop(req.id, None)
            self._acks.pop(req.id, None)
        if h is not None:
            self.audit("notify_dropped", req, outcome=outcome)

    def _release_held(self, req, reason):
        with self._held_lock:
            h = self._held.pop(req.id, None)
            if h is None:
                return
            if req.status != "pending":
                dropped = req.status
                leaves = None
            else:
                dropped = None
                leaves = h["leaves"]
                before = list(getattr(req, "_sent_to", None) or [])
                req._sent_to = before + leaves
                req._held_sending = True
                req._held_leaves = list(leaves)
                req._held_resolve_after = None
                req._held_resolved_status = None
        if dropped is not None:
            self.audit("notify_dropped", req, outcome=dropped)
            return
        self.audit("notify_released", req, reason=reason, transports=sorted(
            {notify_mod.transport_type(t) or "?" for t in leaves}))
        ok = False
        try:
            try:
                notify_mod.send_to(leaves, h["n"])
                ok = True
            except Exception as e:  # noqa: BLE001 -- a request must always settle; the notify error text is never kept
                if not before:                              # nothing was ever delivered
                    self._fail_notify(req, e)
                elif self.approver is not None and not any(
                        getattr(t, "counts_as_delivery", True) for t in before):
                    self.approver.on_undelivered(h["n"], getattr(e, "failures", None) or [])   # only the app has it
            else:
                self.audit("notified", req, path="released", reason=reason)
        finally:
            with self._held_lock:
                req._held_sending = False
                later = req._held_resolve_after
                req._held_resolve_after = None
                st = later or (req.status if req.status not in ("pending", "deciding") else None)
                if ok and st:
                    req._held_resolved_status = st
                else:
                    req._held_leaves = None
            if ok and st:                                   # settled (including deciding->approved) while sending
                for t in leaves:
                    fn = getattr(t, "resolved", None)
                    if fn:
                        try:
                            fn(h["n"], st)
                        except Exception:   # noqa: BLE001
                            pass

    def presence_beat(self, user, visible, tab, peer=None):
        """Record a heartbeat from the approval page. False: rate limited."""
        now = time.time()
        with self._held_lock:
            st = self._presence_rate.get(user)
            if st is None:
                self.rate_map_make_room(self._presence_rate, now)
                st = self._presence_rate[user] = {"t": now, "n": 0}
            if now - st["t"] >= 60:
                st.update(t=now, n=0)
            st["n"] += 1
            if st["n"] > self.PRESENCE_LIMIT_PER_MIN:
                return False
        self.presence.beat(user, visible, tab)
        return True

    def page_shown(self, user, tab, rids):
        """An approval page that is on screen shows these pending requests: a display ack for each."""
        for rid in rids:
            self.display_ack(user, rid, tab, "shown")

    PRESENCE_LIMIT_PER_MIN = 120
    RECEIPT_LIMIT_PER_MIN = 240

    def receipt_unknown(self, peer):
        """A push receipt whose code this broker did not issue (or no longer waits for). It does nothing, and a
        real receipt is checked before this is ever reached, so junk cannot crowd one out. Counted per peer
        only to make a flood visible: `push_receipt_flood` once when a peer passes RECEIPT_LIMIT_PER_MIN in a
        minute, and its total when that minute ends."""
        now = time.time()
        report = None
        with self._held_lock:
            rate = self.__dict__.setdefault("_receipt_rate", {})
            st = rate.get(peer)
            if st is None:
                self.rate_map_make_room(rate, now)
                st = rate[peer] = {"t": now, "n": 0}
            if now - st["t"] >= 60:
                if st["n"] > self.RECEIPT_LIMIT_PER_MIN:
                    report = {"unknown": st["n"], "final": True}
                st.update(t=now, n=0)
            st["n"] += 1
            if st["n"] == self.RECEIPT_LIMIT_PER_MIN + 1:
                report = {"unknown": st["n"]}
        if report is not None:
            self.log("push_receipt_flood", peer=peer, limit_per_min=self.RECEIPT_LIMIT_PER_MIN, **report)

    def _resolved(self, req, status):
        """Tell the transport the request is settled (e.g. edit the chat message)."""
        self._drop_held(req, status)
        sent_to = None
        with self._held_lock:
            if req._held_sending:
                req._held_resolve_after = status    # _release_held resolves its leaves once send_to finishes
            if req._notify_state in ("queued", "sending"):
                req._resolve_after = status     # the send job calls resolved once it is done
                return
            sent_to = getattr(req, "_sent_to", None)
            if req._held_sending and sent_to is not None:
                in_flight = req._held_leaves or ()
                sent_to = [t for t in sent_to if all(t is not x for x in in_flight)]
                if not sent_to:
                    return
        self._call_resolved(req, status, sent_to=sent_to)

    def _call_resolved(self, req, status, sent_to=...):
        fn = getattr(self.notifier, "resolved", None)
        if fn is None or req.mode is None:
            return
        n = req.notification or notify_mod.Notification(
            rid=req.id, tag=f"secret-{req.id[:8]}", title="", text="", names=list(req.names),
            risk=req.risk["level"] if req.risk else None, url="", source=req.source,
            summary=req.summary, expires_at=req.expires)

        if sent_to is ...:
            sent_to = getattr(req, "_sent_to", None)    # None: every transport got it

        def run():
            try:
                if sent_to is None:
                    try:
                        fn(n, status)
                    except Exception:
                        pass
                    return
                for t in sent_to:                       # never tell a transport that did not send
                    one = getattr(t, "resolved", None)
                    if one:
                        try:
                            one(n, status)
                        except Exception:
                            pass
            finally:
                with self._nq_cv:
                    self._nq_pending -= 1
                    self._nq_cv.notify_all()
        # Its own thread (a slow send on the workers never delays it), but counted as pending notify work, so
        # flush_notifications also waits for the resolved calls (e.g. APNs' background cleanup push).
        with self._nq_cv:
            self._nq_pending += 1
        try:
            threading.Thread(target=run, daemon=True).start()
        except BaseException:
            with self._nq_cv:
                self._nq_pending -= 1
                self._nq_cv.notify_all()
            raise

    def _expire_locked(self):
        now = time.time()
        for r in self._by_id.values():
            if r.status == "pending" and now > r.expires:
                r.status = "expired"
                if r.mode == "store":
                    r.spec["value"] = None
                r.spec.pop("secret", None)
                if r.spec.get("kind") == "oauth2":
                    self.oauth2_flows.drop_for(("request", r.id))   # an entered client secret goes with it
                self.audit("expired", r)
                if r.mode == "guidance":
                    r.result = proposals_mod.outcome(r, "expired")
                    self._proposal_settled(r, "expired")
                if r.mode == "rules":
                    r.result = rulesprop_mod.outcome(r, "expired")
                    self._rules_settled(r, "expired")
                if r.mode == "plan" and r.plan_id:
                    self.plans.settle(r.plan_id, "expired")
                self._resolved(r, "expired")
                r.done.set()
        for rid in [k for k, r in self._by_id.items()
                    if r.status != "running" and now > r.expires + (30 if r.session is not None else 300)
                    and not self.downloads.holds(k, now)]:      # a live ticket, a running download, an unread outcome
            r = self._by_id.pop(rid)
            self._by_nonce.pop(r.nonce, None)
            self.downloads.forget(rid)
        self.downloads.sweep(now)           # expired unredeemed tickets: a plan use is given back
        self._gretry_sweep()

    def _finish(self, req, status, error=None, result=None, **extra):
        with self._lock:
            if req.status not in ("pending", "deciding", "running"):
                return False
            req.status, req.error, req.result = status, error, result
            if req.mode == "store":
                req.spec["value"] = None        # never keep a credential longer than needed
            req.spec.pop("secret", None)
            if req.spec.get("kind") == "oauth2":
                self.oauth2_flows.drop_for(("request", req.id))     # an entered client secret goes with it
            if req.mode == "guidance" and req.result is None:
                req.result = proposals_mod.outcome(req, status)
            if req.mode == "rules" and req.result is None:
                req.result = rulesprop_mod.outcome(req, status)
        if req.mode == "ws_message":
            self._ws_held_finished(req, status)     # the frame is forgotten; a deny refuses the type on the session
        if req.mode == "plan" and status != "approved" and req.plan_id:
            self.plans.settle(req.plan_id, status, cooldown=extra.get("via") not in ("client_revoked", "client_disabled"))  # the plan follows its card
        if status == "denied" and req.mode == "rules":       # a denied proposal: that client waits before the next one
            self._rules_denied_at[req.client["id"]] = time.time()
        if status == "denied" and req.mode not in ("guidance", "rules", "plan", "ws_message") and extra.get("via") not in ("client_revoked", "client_disabled"):
            now = time.time()
            for n in req.names:
                self._denied_at[n] = now
        extra["latency_ms"] = int((time.time() - req.created) * 1000)
        self.audit(status, req, error=error, **extra)
        if req.mode == "guidance":
            self._proposal_settled(req, status)
        if req.mode == "rules":
            self._rules_settled(req, status)
        if extra.get("via") not in ("policy", "session") and status != "approved":
            self._resolved(req, status)     # approvals were announced at decision time
        req.done.set()
        if self.approver is not None:
            self.approver.feed.bump()       # wakes the approver app's long poll
        return True

    def _load_proxy_secret(self, config):
        """(secret, header, errors) for approval_proxy_secret_file. A bad setting never crashes the
        broker: it is an ERROR and the listener stays closed (fail closed)."""
        errs, secret = [], None
        header = config.get("approval_proxy_secret_header") or "X-ASB-Proxy-Secret"
        if not isinstance(header, str) or not httpcheck._HEADER_TOKEN.match(header):
            errs.append("approval_proxy_secret_header is not a valid header name")
            header = "X-ASB-Proxy-Secret"
        path = config.get("approval_proxy_secret_file")
        if path is not None:
            try:
                if not isinstance(path, str) or not path:
                    raise OSError
                with open(path) as f:
                    secret = f.read().strip()
            except (OSError, TypeError, UnicodeError):
                errs.append("approval_proxy_secret_file cannot be read (missing, a directory, or not text)")
            else:
                if len(secret) < 16 or not secret.isascii() or any(c.isspace() or ord(c) < 33 for c in secret):
                    errs.append("approval_proxy_secret_file must hold one token of at least 16 printable "
                                "ASCII characters (openssl rand -hex 32)")
                    secret = None
                elif (len(set(secret)) < 6 or any(w in secret.lower() for w in (
                        "changeme", "change-me", "change_me", "placeholder", "example", "your-secret",
                        "your_secret", "secret-here", "xxxxxxxx", "password", "replace"))):
                    errs.append("approval_proxy_secret_file holds a placeholder, not a random token "
                                "(openssl rand -hex 32)")
                    secret = None
        return secret, header, errs

    def proxy_secret_ok(self, headers):
        """True when a proxy secret is configured and `headers` carries it (constant-time compare)."""
        if not self._proxy_secret:
            return False
        got = headers.get(self._proxy_secret_header) or ""
        return hmac.compare_digest(got.encode("utf-8", "replace"), self._proxy_secret.encode())

    @staticmethod
    def _addr_of(text):
        """An ipaddress from one X-Forwarded-For hop (brackets, zone and IPv4-mapped forms handled), else None."""
        t = (text or "").strip()
        if t.startswith("[") and "]" in t:
            t = t[1:t.index("]")]
        try:
            ip = ipaddress.ip_address(t.split("%", 1)[0])
        except ValueError:
            return None
        return ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped else ip

    def _is_proxy_peer(self, peer):
        """Is the socket peer one of `trusted_proxies` (never loopback or an own address in strict mode)?"""
        pip = self._addr_of(peer)
        if pip is None or not self._trusted_proxies:
            return False
        if not self.dest_guard.allow_loopback and (pip.is_loopback or self.dest_guard.is_local(pip)):
            return False
        return any(pip in n for n in self._trusted_proxies)

    def _is_self_peer(self, peer):
        """Loopback or one of this host's own addresses (the health check's caller)."""
        pip = self._addr_of(peer)
        return pip is not None and (pip.is_loopback or self.dest_guard.is_local(pip))

    def client_peer_allowed(self, peer, method, path):
        """The client API's peer gate. With `trusted_proxies` set (and not `client_api_allow_direct`)
        only those socket peers may use it - the real peer, never X-Forwarded-For - before authentication
        and before the unauthenticated enrollment endpoints. A loopback/own caller may GET /healthz."""
        if not self._trusted_proxies or self.cfg.get("client_api_allow_direct") is True:
            return True
        if method == "GET" and path == "/healthz" and self._is_self_peer(peer):
            return True
        return self._is_proxy_peer(peer)

    PEER_OBSERVED_N = 20

    def peer_observed(self, peer, effective, method, path):
        """Log the socket peer of the first PEER_OBSERVED_N client API requests (operator audit + INFO), so the
        operator can verify which address the broker really sees behind a proxy or Docker NAT BEFORE relying on
        the trusted_proxies gate."""
        if self.dest_guard.allow_loopback:
            return                  # (the test harness keeps its audit streams exact)
        with self._ha_rate_lock:
            if self._peer_obs >= self.PEER_OBSERVED_N:
                return
            self._peer_obs += 1
        gated = bool(self._trusted_proxies) and self.cfg.get("client_api_allow_direct") is not True
        self.log("client_peer_observed", peer=peer, effective=effective, method=method, path=path[:40],
                 in_trusted_proxies=self._is_proxy_peer(peer), gated=gated)
        logging.getLogger("secret_broker").info("client API request %d/%d: socket peer %s (effective %s), in "
                                                "trusted_proxies=%s", self._peer_obs, self.PEER_OBSERVED_N,
                                                peer, effective, self._is_proxy_peer(peer))

    def client_peer_refused(self, peer):
        """Audit (rate limited: once a minute per peer, bounded map) that the gate refused `peer`."""
        now = time.time()
        peer = clients_mod.src_key(peer)
        with self._ha_rate_lock:
            st = self._peer_refused.get(peer)
            if st is not None and now - st < 60:
                return
            while st is None and len(self._peer_refused) >= self.RATE_MAP_CAP:
                del self._peer_refused[min(self._peer_refused, key=self._peer_refused.get)]
            self._peer_refused[peer] = now
        self.log("client_peer_refused", peer=peer)

    def effective_addr(self, peer, xff, nets=None):
        """The address to LOG and to key per-source limits on. When the socket peer is one of
        `trusted_proxies` (and not loopback or one of this host's own addresses), walk X-Forwarded-For from
        the RIGHT, skip hops that are themselves trusted proxies and take the first untrusted one. A missing
        or malformed header, or a hop that does not parse, falls back to the socket peer. Otherwise the
        header is ignored. This NEVER feeds a trust decision (peer_trusted, the destination guard, the
        egress marker and the proxy secret all use the socket peer)."""
        nets = self._trusted_proxies if nets is None else nets
        if not nets:
            return peer
        pip = self._addr_of(peer)
        strict = not self.dest_guard.allow_loopback        # (the test harness's peers are all on loopback)
        if (pip is None or (strict and (pip.is_loopback or self.dest_guard.is_local(pip)))
                or not any(pip in n for n in nets)):
            return peer
        for hop in reversed([h for h in (xff or "").split(",")]):
            ip = self._addr_of(hop)
            if ip is None:
                return peer
            if any(ip in n for n in nets):
                continue
            return str(ip)
        return peer

    def listener_open(self):
        """Is the approval listener configured to answer anyone? Strict mode fails closed unless the
        operator set approval_trusted_peers or a proxy secret (or explicitly trusts any peer)."""
        c = self.cfg
        if self._secret_required and not self._proxy_secret:
            return False                # a configured but unusable secret fails closed, whatever else is set
        return bool(c.get("approval_trust_any_peer") is True or c.get("approval_trusted_peers")
                    or self._proxy_secret)

    def peer_trusted(self, peer):
        """May the approval listener believe the identity header of a request from `peer`?

        The listener trusts that header, so it may only ever hear from the SSO proxy. Rules:
          * `approval_trust_any_peer: true` (explicit, loud warning at startup): anyone, as before;
          * loopback and every address of this host's own interfaces are NEVER trusted, whatever
            `approval_trusted_peers` says (the broker's own outbound calls come from there);
          * `approval_trusted_peers` set: only those CIDRs;
          * else `approval_proxy_secret_file` set: any other peer (the secret, checked on every
            request, is the authentication);
          * else: nobody (FAIL CLOSED; a startup ERROR says so)."""
        if self._secret_required and not self._proxy_secret:
            return False
        if self.cfg.get("approval_trust_any_peer") is True:
            return True
        try:
            ip = ipaddress.ip_address(peer.split("%", 1)[0])
        except (ValueError, AttributeError):
            return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        strict = not self.dest_guard.allow_loopback      # tests (Python API only) keep 127.0.0.1 peers
        nets = self.cfg.get("approval_trusted_peers")
        if strict and (ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast
                       or self.dest_guard.is_local(ip)):
            return False
        if nets:
            try:
                return any(ip in ipaddress.ip_network(n, strict=False) for n in nets)
            except ValueError:
                return False
        if self._proxy_secret:
            return True
        return not strict

    def startup_info(self):
        """INFO lines about what is proxy-only (logged once at start)."""
        out = []
        if self._trusted_proxies and self.cfg.get("client_api_allow_direct") is not True:
            out.append("client API: PROXY-ONLY. Every route (including /v1/enroll and /v1/hooks/ha/decide) answers "
                       "403 unless the socket peer is in trusted_proxies; only GET /healthz works from loopback. "
                       "Home Assistant and asb clients must go through the proxy, or set client_api_allow_direct")
        return out

    def trust_errors(self):
        """Startup ERRORS about the approval listener (it is closed until fixed)."""
        out = list(self._secret_errors)
        if self._secret_required and not self._proxy_secret:
            out.append("approval listener is CLOSED (every request gets 403): approval_proxy_secret_file is set "
                       "but unusable, and a configured secret is never skipped")
        elif not self.listener_open():
            out.append("approval listener is CLOSED (every request gets 403): set approval_trusted_peers "
                       "(the SSO proxy's CIDR) and/or approval_proxy_secret_file; "
                       "approval_trust_any_peer: true restores the old trust-everyone behaviour")
        return out

    def trust_warnings(self):
        """Startup warnings about who the approval listener believes (logged once at start)."""
        out = []
        if self.cfg.get("ip_literal_any_port") is True:
            out.append("ip_literal_any_port is true: bare IP-literal allowed_hosts entries of human-managed catalog "
                       "entries match ANY port again. Migrate allowed_hosts to host:port (for example "
                       "10.0.1.175:8086), then remove the flag. Loopback, own addresses, the broker's own listener "
                       "ports and own_ports stay refused; credentials created through requests still need host:port")
        if self.cfg.get("approval_trust_any_peer") is True:
            out.append("approval_trust_any_peer is true: the approval listener believes the identity header "
                       "from ANY peer. Anything that can reach it, including this broker's own outbound "
                       "calls, can act as the approver. Set approval_trusted_peers or "
                       "approval_proxy_secret_file instead.")
            return out
        nets = self.cfg.get("approval_trusted_peers") or []
        for n in nets:
            try:
                net = ipaddress.ip_network(n, strict=False)
            except ValueError:
                continue
            if net.prefixlen < (24 if net.version == 4 else 64):
                out.append(f"approval_trusted_peers entry {str(n)[:64]} is broader than /{24 if net.version == 4 else 64}: "
                           "list the SSO proxy's own fixed address or subnet (172.16.0.0/12 and 10.0.0.0/8 trust "
                           "every container and VM in them)")
            own = [a for a in self.dest_guard.locals() if parse_ip_safe(a) in net]
            if net.overlaps(ipaddress.ip_network("127.0.0.0/8")) or net.overlaps(ipaddress.ip_network("::1/128")) or own:
                out.append(f"approval_trusted_peers entry {str(n)[:64]} includes loopback or an address of this "
                           "host: those peers are never trusted")
        gateways = set()
        for a in self.dest_guard.locals():
            ip = parse_ip_safe(a)
            if ip is not None and ip.version == 4 and ip.is_private and not ip.is_loopback:
                gateways.add(ipaddress.ip_address(int(ip) >> 8 << 8 | 1))       # the usual bridge gateway (.1)
        for key, nets_ in (("trusted_proxies", self._trusted_proxies), ("approval_trusted_proxies", self._approval_proxies)):
            for n in nets_:
                if n.overlaps(ipaddress.ip_network("127.0.0.0/8")) or n.overlaps(ipaddress.ip_network("::1/128")) or any(
                        parse_ip_safe(a) in n for a in self.dest_guard.locals()):
                    out.append(f"{key} entry {str(n)[:64]} includes loopback or an address of this host: those "
                               "peers are IGNORED, so a proxy on this host would be refused" +
                               (" by the client API" if key == "trusted_proxies" else "") +
                               " (X-Forwarded-For is never read from them)")
                if n.prefixlen < (29 if n.version == 4 else 64):
                    out.append(f"{key} entry {str(n)[:64]} is broader than /{29 if n.version == 4 else 64}: every host "
                               "in it can set the client address that is logged and rate limited")
                if any(g in n for g in gateways):
                    out.append(f"{key} entry {str(n)[:64]} contains a likely Docker bridge gateway (.1): with published "
                               "ports the peer the broker sees may be the gateway, not the proxy; verify with the audit "
                               "log's peer field and firewall the published port to the proxy's address")
        if self._trusted_proxies and self.cfg.get("client_api_allow_direct") is True:
            out.append("client_api_allow_direct is true: clients that connect to the client API directly (not through a "
                       "trusted proxy) are accepted, so they bypass the proxy and any per-client checks it makes")
        if nets and not self._proxy_secret:
            out.append("approval_trusted_peers is the only check: any host in those CIDRs (including an agent's own "
                       "VM, if it is inside) can send the identity header. Add approval_proxy_secret_file.")
        return out

    HA_LIMIT_PER_MIN = 60
    RATE_MAP_CAP = 4096     # hard bound on every per-IP / per-user limiter map

    HA_UNAUTH_LIMIT_PER_MIN = 120   # ONE shared bucket for all missing/wrong-key hook requests

    @staticmethod
    def rate_map_make_room(m, now, window=60):
        """Make room for one NEW key in limiter map `m` without ever refusing
        it: when at RATE_MAP_CAP, prune expired entries, and if still full
        evict the entry with the oldest window start. Call with the map's lock
        held."""
        if len(m) >= Broker.RATE_MAP_CAP:
            for k in [k for k, v in m.items() if now - v["t"] >= window]:
                del m[k]
            while len(m) >= Broker.RATE_MAP_CAP:
                del m[min(m, key=lambda k: m[k]["t"])]

    def ha_rate_ok(self, ip):
        """Fixed-window limit on the Home Assistant hook, per source IP. Only
        called for requests that presented the correct hook key. The first drop
        in a window is audited."""
        now = time.time()
        ip = clients_mod.src_key(ip)
        with self._ha_rate_lock:
            st = self._ha_rate.get(ip)
            if st is None:
                self.rate_map_make_room(self._ha_rate, now)
                st = self._ha_rate[ip] = {"t": now, "n": 0, "drop": 0}
            if now - st["t"] >= 60:
                st.update(t=now, n=0, drop=0)
            st["n"] += 1
            if st["n"] <= self.HA_LIMIT_PER_MIN:
                return True
            st["drop"] += 1
            first = st["drop"] == 1
        if first:
            self.log("ha_decide_dropped", peer=ip, limit_per_min=self.HA_LIMIT_PER_MIN)
        return False

    def ha_unauth_ok(self, ip):
        """Shared fixed-window limit for hook requests with a missing/wrong key.
        Creates no per-source state, so bad-key traffic cannot fill or churn the
        per-IP map or starve the authenticated caller. First drop per window is
        audited."""
        now = time.time()
        with self._ha_rate_lock:
            st = self._ha_unauth
            if now - st["t"] >= 60:
                st.update(t=now, n=0, drop=0)
            st["n"] += 1
            if st["n"] <= self.HA_UNAUTH_LIMIT_PER_MIN:
                return True
            st["drop"] += 1
            first = st["drop"] == 1
        if first:
            self.log("ha_decide_dropped", peer=ip, limit_per_min=self.HA_UNAUTH_LIMIT_PER_MIN,
                     unauthenticated=True)
        return False

    APP_LIMIT_PER_MIN = 60          # approver API, per source IP, valid OIDC tokens
    APP_UNAUTH_LIMIT_PER_MIN = 120  # approver API: ONE shared bucket for missing/refused tokens

    def app_rate_ok(self, ip):
        """Fixed-window limit on the approver API per source IP, for requests whose OIDC token
        verified (the HA hook shape). The first drop in a window is audited."""
        now = time.time()
        ip = clients_mod.src_key(ip)
        with self._ha_rate_lock:
            st = self._app_rate.get(ip)
            if st is None:
                self.rate_map_make_room(self._app_rate, now)
                st = self._app_rate[ip] = {"t": now, "n": 0, "drop": 0}
            if now - st["t"] >= 60:
                st.update(t=now, n=0, drop=0)
            st["n"] += 1
            if st["n"] <= self.APP_LIMIT_PER_MIN:
                return True
            st["drop"] += 1
            first = st["drop"] == 1
        if first:
            self.log("approver_rate_limited", peer=ip, limit_per_min=self.APP_LIMIT_PER_MIN)
        return False

    def app_unauth_ok(self, ip):
        """Shared fixed-window limit for approver API requests whose token was missing or refused.
        No per-source state, so a flood cannot fill the per-IP map or lock out the real app."""
        now = time.time()
        with self._ha_rate_lock:
            st = self._app_unauth
            if now - st["t"] >= 60:
                st.update(t=now, n=0, drop=0)
            st["n"] += 1
            if st["n"] <= self.APP_UNAUTH_LIMIT_PER_MIN:
                return True
            st["drop"] += 1
            first = st["drop"] == 1
        if first:
            self.log("approver_rate_limited", peer=ip, limit_per_min=self.APP_UNAUTH_LIMIT_PER_MIN,
                     unauthenticated=True)
        return False

    CSRF_COOKIE = "sb_csrf"
    TEST_NONCE = "test-harness-nonce"

    CSRF_COOKIE_LIFETIME_S = 12 * 3600       # absolute: the server checks the timestamp inside the cookie

    def csrf_cookie_new(self, user):
        """(cookie value, nonce): a server-issued nonce with its issue time, signed and bound to `user`."""
        nonce, ts = secrets.token_hex(16), int(time.time())
        mac = hmac.new(self._csrf_key, f"cookie:{user}:{nonce}:{ts}".encode(), hashlib.sha256).hexdigest()[:32]
        return f"{nonce}.{ts}.{mac}", nonce

    def csrf_cookie_nonce(self, user, raw):
        """The nonce inside a cookie value that is genuinely ours, for `user` and younger than the lifetime,
        else None (the page then mints a fresh one: a login, a navigation without the cookie or an expired
        cookie all rotate it)."""
        parts = (raw or "").split(".")
        if len(parts) != 3:
            return None
        nonce, ts, mac = parts
        if not re.fullmatch(r"[0-9a-f]{32}", nonce) or not ts.isdigit() or len(ts) > 12 or len(mac) != 32:
            return None
        age = time.time() - int(ts)
        if age < -60 or age > self.CSRF_COOKIE_LIFETIME_S:
            return None
        want = hmac.new(self._csrf_key, f"cookie:{user}:{nonce}:{ts}".encode(), hashlib.sha256).hexdigest()[:32]
        return nonce if hmac.compare_digest(mac, want) else None

    def csrf_token(self, user, nonce=None):
        """Token a page must echo back with a decision: bound to the identity AND to the browser's
        cookie nonce (double submit), so one user's page, or a token scraped from a body, cannot be
        replayed without the HttpOnly cookie. Without a nonce only the test harness (Python API
        flag) gets a token, for its fixed nonce."""
        if nonce is None:
            if not self.dest_guard.allow_loopback:
                raise ValueError("a csrf token needs the browser's cookie nonce")
            nonce = self.TEST_NONCE
        return hmac.new(self._csrf_key, f"csrf:{user}:{nonce}".encode(), hashlib.sha256).hexdigest()

    def open_ids(self):
        """Ids of requests still open (pending or running), taken under the lock."""
        with self._lock:
            return {r.id for r in self._by_id.values() if r.status in ("pending", "running")}

    def attention(self):
        """What is waiting for the human: open requests plus pending client enrollments."""
        return len(self.pending()) + len(self.clients.pending())

    def pending(self):
        """Open requests, oldest first."""
        with self._lock:
            self._expire_locked()
            rows = [r for r in self._by_id.values()
                    if r.status == "pending" and r.session is None and not r.routing]
        return sorted(rows, key=lambda r: r.created)

    TG_REFUSALS_PER_WINDOW, TG_WINDOW_S = 10, 60

    def telegram_tap(self, tap):
        """One Telegram button tap, already checked by the transport for sender, chat and
        message. A refused tap decides nothing; an accepted one goes through decide_via on
        channel `telegram` (token required, never Always or a grant). Returns the status
        the transport turns into a toast (0 = refused before deciding)."""
        user = tap.get("user")
        who = f"telegram:{user}" if isinstance(user, int) and not isinstance(user, bool) else "telegram:unknown"
        if tap.get("refused"):
            self._tg_refused(reason=tap["refused"], user=who)
            return 410 if tap["refused"] == "settled" else 0
        grant = tap["decision"] == "grant"      # the quick prompt's "Allow for N min" (Broker._notify_grant)
        code, _ = self.decide_via("telegram", tap["rid"], "approve" if grant else tap["decision"], who,
                                  token=tap["token"], notify_grant=grant)
        if code not in (200, 403):      # decide_via already logs telegram_decide_refused for a 403
            self._tg_refused(reason="status", status=code, rid=tap["rid"], user=who)
        return code

    def _tg_refused(self, **fields):
        """Audit a refused tap; at most TG_REFUSALS_PER_WINDOW lines per window, the rest
        counted onto the first line of the next window."""
        now = self.presence_clock()
        with self._tg_lock:
            w = self._tg_refusals
            if w["t"] is None or now - w["t"] >= self.TG_WINDOW_S:
                w["t"], w["n"], dropped, w["drop"] = now, 0, w["drop"], 0
            else:
                dropped = 0
            if w["n"] >= self.TG_REFUSALS_PER_WINDOW:
                w["drop"] += 1
                return
            w["n"] += 1
        if dropped:
            fields["suppressed"] = dropped
        self.log("telegram_decide_refused", **fields)

    def decide_via(self, channel, rid, decision, actor, *, token=None, always=False,
                   nonce=None, peer=None, client_ip=None, grant_minutes=None, ssh_rule=None,
                   apply=None, credential=None, rule_scope="client", plan=None, session_limits=None,
                   exec_host=None, confirm_replace=False, proposal=None, grant_kind=None, notify_grant=False,
                   always_kind=None, **audit_extra):
        """The single entry for every decision. Returns (http_status, req):
        200 decided; 403 wrong/missing token; 404 unknown; 410 already decided,
        expired or token spent (no state change). `decision` is "approve" or
        "deny". Enforced here and nowhere else: the single-decision claim, the
        token check (constant time; spent on match, and it dies with any
        decision), no always-allow rule from channels that may not create one,
        and the audit fields. A guidance proposal (mode "guidance") can only be decided
        on a channel without a token (dashboard, link), after a human saw it: an approval
        needs `apply`, the entry indexes the approver ticked (none, or one out of range,
        is 400 and nothing is claimed), and carries no Always, grant or SSH rule.
        `rule_scope` ("client", the default, or "any") says whom an Always, timed grant or SSH
        rule created by this decision applies to: only the requesting client, or every client. `ssh_rule` ({"days": n|None}) asks to also create a
        standing per-host SSH rule from this request: only channels that may, and
        only an eligible request; otherwise ssh_rule_refused is audited and the
        request is left pending (403 for a channel that may not, 409 otherwise).
        The request is found by `rid`, or by `nonce` (the
        approval-link channel), or, for token channels with neither, by the
        token alone. Channel authentication (SSO header, CSRF, origin guards)
        is the caller's job. Unknown channel or decision raises ValueError. `notify_grant` (token channels only):
        the notification's "Allow N min" button. The grant's kind and minutes are the ones the broker put on that
        notification (`req.notify_grant`), never the caller's, and only while "grant" was offered. `always_kind`
        (`risk` or `any`, channels that may create an Always): also make an Always of that kind (Broker.always_kinds);
        `grant_kind` with `grant_minutes`: a timed one (Broker.grant_kinds). Either is for the requesting client."""
        ch = CHANNELS.get(channel)
        if ch is None:
            raise ValueError(f"unknown decision channel {channel!r}")
        if decision not in ("approve", "deny"):
            raise ValueError("decision must be approve or deny")
        approve = decision == "approve"
        always = (always if approve and ch.may_create_always else False) or False
        if always not in (False, True, "script"):
            always = True
        grant_minutes = grant_minutes if (approve and ch.may_create_grant) else None
        notify_grant = bool(notify_grant and approve and ch.token_required)
        grant_kind = (grant_kind or grants_mod.RISK_KIND) if grant_minutes is not None else None
        if grant_kind is not None and grant_kind not in aopts_mod.KINDS:
            return 400, None
        always_kind = always_kind if (approve and ch.may_create_always) else None
        if always_kind is not None and (always_kind not in aopts_mod.KINDS or always or grant_minutes is not None):
            return 400, None            # one lasting choice per decision
        if grant_minutes is not None and not self.grant_minutes_ok(grant_minutes, grant_kind):
            return 400, None            # unknown duration: nothing is claimed or changed
        if ssh_rule is not None and not (approve and ch.may_create_ssh_rule):
            self.log("ssh_rule_refused", reason="not_eligible", channel=channel, user=actor, peer=peer,
                     client_ip=client_ip, why="channel may not create rules")
            return 403, None            # nothing is claimed or changed
        rule_refused = None
        check = ch.token_required or token is not None
        digest = hashlib.sha256((token or "").encode()).digest()
        stale_log, refused_log, code, req = False, False, None, None
        unoffered = gone = None
        with self._lock:
            self._expire_locked()
            if nonce is not None:
                cands = [r for r in [self._by_nonce.get(nonce)] if r is not None]
                if not cands or cands[0].status != "pending" or cands[0].session is not None:
                    code, stale_log = 404 if not cands else 410, True
            elif rid:
                r = self._by_id.get(rid)
                if r is None:
                    code, cands = 404, []
                elif r.status != "pending" or r.session is not None:
                    code, cands, stale_log = 410, [], not check
                else:
                    cands = [r]
            elif check:
                cands = [r for r in self._by_id.values() if r.status == "pending"]
            else:
                code, cands = 404, []
            if code is None:
                if check:
                    match = None
                    for r in cands:
                        if r.action_hash is not None and hmac.compare_digest(r.action_hash, digest):
                            match = r
                    if match is None:
                        code, refused_log = (403 if cands else 410), True
                    elif ch.token_required and (("grant" if notify_grant else decision) not in match.offered
                                                or (notify_grant and not match.notify_grant)
                                                or (approve and not quick_mod.token_may_approve(match))
                                                or (approve and quick_mod.identity_warning(self, match))):
                        # Token is valid but this action was never offered (action
                        # policy): refuse like a bad token and do NOT spend it.
                        code, refused_log, unoffered = 403, True, match
                    elif notify_grant and not self.grant_minutes_ok(match.notify_grant[1]):
                        # the offered minutes are no longer allowed (durations or max_minutes changed since the
                        # notification went out): refuse, and do NOT spend the token, so Approve still works
                        code, refused_log, unoffered = 409, True, match
                    else:
                        match.action_hash = None        # spent, whatever happens next
                        req = match
                        if notify_grant:                # exactly the grant the notification offered
                            grant_kind, grant_minutes = match.notify_grant
                else:
                    req = cands[0]
                if req is not None and approve and not self.clients.is_active(req.client["id"]):
                    gone = req              # its client was revoked while it waited: never approvable
                    req, code = None, 410
                    gone.status = "deciding"
                if req is not None and req.mode == "guidance":
                    sel = frozenset(apply or ()) if approve else frozenset()
                    n_ent = len(req.spec.get("entries") or ())
                    if (always or always_kind or grant_minutes is not None or ssh_rule is not None
                            or (approve and (not sel or any(
                                not isinstance(i, int) or not 0 <= i < n_ent for i in sel)))):
                        req, code = None, 400   # nothing is claimed or changed
                    else:
                        req.apply, req.guidance_base_check = sel, channel == "app"
                if req is not None and req.mode == "rules":
                    n_ent = len(req.spec.get("entries") or ())
                    po = proposal or {}
                    sel = (frozenset(range(n_ent)) if po.get("all") else frozenset(apply or ())) if approve else frozenset()
                    exp = po.get("expiry") or ""
                    if (always or always_kind or grant_minutes is not None or ssh_rule is not None
                            or credential is not None or exp not in ("",) + tuple(c for c in rulesprop_mod.EXPIRY_CHOICES if c != "never")
                            or (approve and (not sel or any(
                                not isinstance(i, int) or not 0 <= i < n_ent for i in sel)))):
                        req, code = None, 400   # nothing is claimed or changed
                    else:
                        req.apply, req.rules_expiry = sel, exp or None
                        req.guidance_base_check = channel == "app"
                if req is not None and req.mode == "plan":
                    # a plan is approved only on the approval pages, with a chosen duration (never
                    # longer than asked) and, for a high plan, the second confirmation; never an
                    # Always, grant or SSH rule
                    pl = plan or {}
                    gs = pl.get("granted_s")
                    if (always or always_kind or grant_minutes is not None or ssh_rule is not None
                            or credential is not None or (approve and (plan is None or gs not in plans_mod.duration_choices(
                                req.spec["requested_s"])))):
                        req, code = None, 400   # nothing is claimed or changed
                    elif approve and req.spec["tier"] == "high" and not pl.get("confirmed"):
                        req, code = None, 409   # needs the second confirmation
                    elif approve:
                        req.spec["granted_s"] = gs
                elif req is not None and plan is not None:
                    req, code = None, 400
                if req is not None and req.mode == "credential":
                    # approval needs the human's validated entry (see submit_credential) and carries
                    # no Always, grant or SSH rule; a denial needs nothing
                    if always or always_kind or grant_minutes is not None or ssh_rule is not None or (
                            approve and credential is None):
                        req, code = None, 400   # nothing is claimed or changed
                    elif approve:
                        req.spec["final"], req.spec["secret"] = credential
                elif req is not None and credential is not None:
                    req, code = None, 400
                if req is not None and req.mode == "sudo" and (
                        always or always_kind or ssh_rule is not None or credential is not None
                        or plan is not None or session_limits is not None
                        or (grant_minutes is not None and (grant_kind != grants_mod.RISK_KIND
                                                           or grants_mod.RISK_KIND not in self._root_grant_kinds(req)[0]))):
                    # a root command is approved once, as shown, or with a root grant (every root command from this
                    # machine for N minutes) where the card offers one; nothing is claimed
                    req, code = None, 400
                if req is not None and self._ssh_ask(req) and (
                        always or always_kind or grant_minutes is not None or ssh_rule is not None):
                    req, code = None, 400   # this key asks every time: nothing standing can be created from it
                if req is not None and req.mode == "exec" and (
                        always or ssh_rule is not None or credential is not None
                        or plan is not None or session_limits is not None
                        or ((grant_minutes is not None or always_kind) and self._exec_grant_problem(req))):
                    # a remote command is approved once, as shown, or with a timed or Always grant pinned to its
                    # host's verified key and account; never the older standing Always
                    req, code = None, 400
                elif req is not None and req.mode == "exec" and approve and req.spec.get("probe") != "ready":
                    req, code = None, 400   # the host check is unfinished or failed: nothing can be approved, nothing is claimed
                elif req is not None and req.mode == "exec" and req.spec.get("host_state"):
                    # a host the key does not fully pin: a person on a web channel decides, once; the choice
                    # (once, remember, replace) is validated here against what the card could have offered
                    problem = self._exec_choice_problem(req, approve, exec_host, confirm_replace)
                    if problem or (approve and ch.token_required):     # a notification's Deny still denies it
                        req, code = None, 400
                elif req is not None and exec_host is not None:
                    req, code = None, 400   # a host-key choice on anything else claims nothing
                if req is not None and req.mode == "ws_message" and (
                        always not in (False, True) or ssh_rule is not None
                        or credential is not None or plan is not None or session_limits is not None):
                    req, code = None, 400   # sent once as shown, or with Always: its type added to the allow list
                if req is not None and req.mode == "session":
                    # no grant or SSH rule; an Always stores a session rule bounded by this card
                    # (_session_always_create); the approver may only shorten the limits
                    fin = sessions_mod.check_limits(session_limits, req.spec) if approve else (0, 0)
                    if always not in (False, True) or ssh_rule is not None or fin is None:
                        req, code = None, 400   # nothing is claimed or changed
                    elif approve:
                        req.spec["final"] = fin
                elif req is not None and session_limits is not None:
                    req, code = None, 400
                if req is not None and ssh_rule is not None:
                    ok_r, cls_r = self.ssh_rule_eligibility(req)
                    if not ok_r:
                        rule_refused, req, code = (req, cls_r), None, 409
                if req is not None:
                    req.status = "deciding"     # claim it: a second submit must not also act
                    if req.mode == "plan" and approve and req.plan_id:
                        self.plans.claim(req.plan_id)   # stop PlanStore from expiring pending_until while activating
                    if req.mode == "exec" and req.spec.get("host_state") and approve:
                        req.exec_choice, req.exec_channel = exec_host or "once", channel
        if req is None:
            if gone is not None:
                self._finish(gone, "denied", error="this client was revoked", via="client_revoked")
            if rule_refused is not None:
                self.audit("ssh_rule_refused", rule_refused[0], credential=rule_refused[0].names[0],
                           reason=rule_refused[1], channel=channel, approver=actor, approver_peer=peer,
                           approver_ip=client_ip)
            if unoffered is not None:
                self.audit("decision_refused", unoffered, channel=channel, decision=decision,
                           reason="grant no longer allowed" if code == 409 else "action not offered", approver=actor, approver_peer=peer,
                           approver_ip=client_ip)
            if refused_log:
                self.log(f"{channel}_decide_refused", user=actor, peer=peer, client_ip=client_ip,
                         status=code)
            elif stale_log:
                self.log("approval_stale", user=actor, peer=peer, client_ip=client_ip,
                         approve=approve)
            return code, None
        who = {"via": "user", "approver": actor, "approver_peer": peer, "approver_ip": client_ip,
               "channel": channel}
        who.update(audit_extra)
        if grant_minutes is not None:
            who["grant_minutes"] = grant_minutes
            who["grant_kind"] = grant_kind
        req.approver = actor
        req.action_hash = None           # a push-button token dies with the decision
        # The decision itself is recorded and announced immediately.
        if ssh_rule is not None:
            who["ssh_rule_requested"] = True
        self.audit("decided", req, decision=decision, always_requested=bool(always or always_kind),
                   **({"always_kind": always_kind} if always_kind else {}),
                   **({"always_bound": "script"} if always == "script" else {}), **who)
        if not approve:
            self._finish(req, "denied", **who)
            return 200, req
        if not self.clients.is_active(req.client["id"]):
            # Revoked right after claim: never create rules or release
            self._finish(req, "denied", error="this client was revoked", via="client_revoked")
            return 200, req
        rscope = "any" if rule_scope == "any" else "client"
        # `always` is the older standing Always (a cached page or an older app): no card or app offers it now
        if always and req.mode == "session":
            self._session_always_create(req, actor, channel, who, rscope)
        elif always and req.mode == "ws_message":
            self._ws_allow_type_always(req, actor, channel, who)
        elif always:
            self._always_create(req, actor, channel, who, rscope, bound=always == "script")
        if grant_minutes is not None or always_kind is not None:
            self._grant_create(req, grant_minutes, actor, channel,
                               {k: v for k, v in who.items() if k not in ("grant_minutes", "grant_kind")},
                               kind=always_kind or grant_kind)
        if ssh_rule is not None:
            req.ssh_rule = self._ssh_rule_create(req, ssh_rule["days"], actor, channel, who,
                                                 self._rule_client(req, rscope))
        if not self.clients.is_active(req.client["id"]):
            self._finish(req, "denied", error="this client was revoked", via="client_revoked")
            return 200, req
        self._resolved(req, "approved")
        # Releasing can take seconds (vault unlock, upstream call). It runs off
        # the request thread: the approver's page has already been answered, the
        # result reaches the client through its poll, and any failure is audited
        # and surfaced to the client, never to the approver.
        threading.Thread(target=self._release_and_finish, args=(req, who), daemon=True).start()
        return 200, req

    # -- time-boxed grants (see grants.py) ----------------------------------
    # Changing a setting ends every root or host grant it no longer allows, at once and for good (_end_root_grants):
    # setting it back never revives one.
    @property
    def grants_cfg(self):
        return self._grants_cfg

    @grants_cfg.setter
    def grants_cfg(self, value):
        self._grants_cfg = value
        self._cfg_changed_end_root_grants()

    @property
    def sudo_cfg(self):
        return self._sudo_cfg

    @sudo_cfg.setter
    def sudo_cfg(self, value):
        self._sudo_cfg = value
        self._cfg_changed_end_root_grants()

    def _cfg_changed_end_root_grants(self):
        if all(getattr(self, a, None) is not None
               for a in ("grants", "clients", "_grants_cfg", "_sudo_cfg", "_exec_cfg")):
            self._end_root_grants()

    def _init_grants(self, config):
        self.grants_cfg = grants_mod.parse_config(config.get("timed_grants"))
        apath = self._audit._path
        gpath = os.path.join(os.path.dirname(os.path.abspath(apath)), "grants.json") if apath else None
        # the last "Allow for" duration each approver chose: the next prompt's timed button offers it
        self.grant_prefs = prompt_mod.GrantPrefs(
            os.path.join(os.path.dirname(os.path.abspath(apath)), "approver_prefs.json") if apath else None)
        self.grants = grants_mod.GrantStore(gpath, self.log, clock=clock_mod.now,
                                            max_minutes=self.grants_cfg["max_minutes"],
                                            resolve_exec=self._pinned_host_fp)
        if self.grants_cfg["enabled"]:      # disabled: any persisted grants are ignored
            # loaded by _initial_load, once the catalog is in: an exec grant saved before format 6 names its host,
            # and converting it needs the host key that host is pinned to now (vault metadata)
            threading.Thread(target=self._grant_sweeper, daemon=True).start()

    def _init_servers(self):
        """The server directory (serverdir.py): labels for SSH servers by host key, loaded by _initial_load once
        the catalog (and so every key's known_hosts, the seed) is in."""
        apath = self._audit._path
        spath = os.path.join(os.path.dirname(os.path.abspath(apath)), "servers.json") if apath else None
        self.servers = serverdir_mod.ServerDir(spath, self.log, clock_mod.now)
        mpath = os.path.join(os.path.dirname(os.path.abspath(apath)), "machines.json") if apath else None
        self.machines = machines_mod.MachineDir(mpath, self.log, clock_mod.now)
        machines_mod._active = self.machines     # card helpers that have no broker handle read names here

    def _known_hosts_seed(self):
        """{fingerprint: [names]} from every SSH key's known_hosts (the directory's first-start seed)."""
        out = {}
        for sc in self.cfg["secrets"].values():
            for fp, names in (((sc.get("ssh_hosts") or {}).get("known")) or {}).items():
                out.setdefault(fp, [])
                out[fp] += [n for n in names if n not in out[fp]]
        return out

    def server_naming(self, req):
        """How a pending ssh_sign request's server is named (serverdir.resolve), from the directory as it is now."""
        if req is None or req.mode != "ssh_sign":
            return None
        host = req.spec.get("host")
        if not host:
            return None
        return serverdir_mod.resolve(host, self.servers, host.get("suggested") or host.get("claimed"),
                                     self._pinned_fps)

    def _pinned_fps(self, name):
        """Host keys any SSH key's known hosts pin `name` to (the authority a saved label must never contradict)."""
        n = serverdir_mod.clean_name(name)
        out = set()
        for sc in list(self.cfg["secrets"].values()):   # no lock: callers may hold _cfg_lock (a snapshot, as the seed)
            for fp, names in list((((sc.get("ssh_hosts") or {}).get("known")) or {}).items()):
                if n and any(serverdir_mod.clean_name(serverdir_mod.dest_host(x)) == n for x in names):
                    out.add(fp)
        return sorted(out)

    def apply_server_name(self, req, choice, user, channel):
        """The approver's "Save this name" choice on a card (dashboard or link page; an approver app only
        through a host-key replace, which moves the name with the key), whatever the decision.
        `choice` = {"action": save|add|replace, "name": text, "confirmed": bool}. -> an outcome word, audited."""
        naming = self.server_naming(req)
        if not choice or naming is None:
            return None
        if channel not in serverdir_mod.CHANNELS:
            return "refused"
        if not choice.get("confirmed"):
            return "unconfirmed"
        action, host = choice.get("action"), req.spec["host"]
        name = serverdir_mod.clean_name(choice.get("name")) if choice.get("name") else naming["suggested"]
        if action != naming["offer"] or not name:
            self.log("server_name_refused", request_id=req.id, host_fp=host.get("fp"), action=str(action)[:16],
                     user=user, channel=channel, reason="not offered" if name else "bad name")
            return "refused"
        if action == "replace":
            if name != naming["suggested"]:
                return "refused"        # only the name the banner is about can move
            done = self.servers.replace(name, host["fp"], user, channel, key_type=host.get("type"),
                                        request_id=req.id)
        else:
            if self.servers.keys_for(name) and name != naming["suggested"]:
                return "refused"        # an edited name saved for another key needs the replace banner
            if any(k != host["fp"] for k in self._pinned_fps(name)):
                self.log("server_name_refused", request_id=req.id, host_fp=host.get("fp"), action=str(action)[:16],
                         user=user, channel=channel, reason="pinned to another host key")
                return "refused"        # a key's known hosts pin it elsewhere: a label never contradicts a pin
            addr = naming["suggested"] if serverdir_mod.is_ip(naming["suggested"] or "") else None
            done = self.servers.save(host["fp"], name, user, channel, key_type=host.get("type"), address=addr,
                                     request_id=req.id)
        return "saved" if done else "refused"

    def _grant_sweeper(self):
        while True:
            time.sleep(15)
            try:
                self.grants.sweep()         # audits grant_expired
                self._end_root_grants()     # audits grant_revoked for a root grant whose client lost the right
            except Exception:  # noqa: BLE001 -- never let the sweeper die
                pass

    def grant_minutes_ok(self, minutes, kind=None):
        """True when `minutes` is a duration offered for a grant of `kind` (a host grant has its own list)."""
        c = self.grants_cfg
        if not (c["enabled"] and isinstance(minutes, int) and not isinstance(minutes, bool)):
            return False
        if kind == grants_mod.HOST_KIND:
            return minutes in self.grant_host_durations()
        return minutes in c["durations"] and 0 < minutes <= c["max_minutes"]

    def _notify_grant(self, req, minutes):
        """(kind, minutes) for a quick "Allow for N min" button, or None. The kind is `risk` (everything with this
        credential from this client rated at or below this request's rating) where the card offers it; never `any`,
        which needs the card's second confirmation (see quick_grant_ok)."""
        if minutes not in self.grant_durations() or not self.quick_grant_ok(req):
            return None
        return (grants_mod.RISK_KIND, minutes)

    def quick_grant_ok(self, req):
        """Whether a timed `risk` grant may be a one-tap choice for `req`: a quick place's "Allow for N min", the
        card's default pick, the apps' `default_grant` and the older apps' `grant:<minutes>`. Not on a root command
        (every root command from that machine), not on an unrated request, and not on a request with a warning about
        which machine it is (quickprompt.identity_warning: read on the full view, where Once is the pick). A request
        rated high is treated as any other (Ryan, 2026-12-31): "up to high" is the one-tap choice there too, with no
        second tap."""
        if req.mode == "sudo" or grants_mod.RISK_KIND not in self.grant_kinds(req)[0]:
            return False
        return self.grant_view(req)["rated"] and not quick_mod.identity_warning(self, req)

    def grant_durations(self):
        """Minutes offered on the approval card; empty when grants are off."""
        return list(self.grants_cfg["durations"]) if self.grants_cfg["enabled"] else []

    def grant_host_durations(self):
        """Minutes offered for a host grant (timed_grants.host_durations); empty when grants or the kind are off."""
        c = self.grants_cfg
        return list(c["host_durations"]) if c["enabled"] and grants_mod.HOST_KIND in c["kinds"] else []

    def grant_kind_durations(self, kind):
        """Minutes offered for a grant of `kind` on a card or in an app."""
        return self.grant_host_durations() if kind == grants_mod.HOST_KIND else self.grant_durations()

    def grant_eligibility(self, req):
        """(ok, reason): whether an approval of `req` may also create a grant of any kind."""
        kinds, why = self.grant_kinds(req)
        return (True, "") if kinds else (False, why)

    @staticmethod
    def _pinned_fp_from(sc, host, port):
        raw = ((sc.get("_meta") or {}).get("ssh_hosts") or {}).get("known_hosts") or []
        allowed = (sc.get("ssh_hosts") or {}).get("allowed") or []
        if not execprobe_mod.host_allowed(allowed, host):
            return None
        fps = sorted(sshkey.parse_known_hosts(sshkey.known_host_lines(raw, host, port)))
        return fps[0] if len(fps) == 1 else None     # several pinned keys: which one a grant meant is unknown

    def _pinned_host_fp(self, names, host, port, account):
        """The host key a saved exec grant's (host, port) is pinned to now, or None (migration of old exec grants)."""
        if len(names) != 1:
            return None
        sc = self.cfg["secrets"].get(names[0])
        return self._pinned_fp_from(sc, host, port) if sc else None

    def grant_target(self, req):
        """(host key fp, account) an exec or ssh_sign grant from `req` is pinned to, or None."""
        if req.mode == "exec":
            return aopts_mod.exec_target(req.spec)
        if req.mode == "ssh_sign":
            fp, account, _ = sshrules_mod.identity(req.spec)
            return (fp, account) if fp else None
        return None

    def grant_view(self, req):
        """The request as grant matching sees it (approvalopts.view; an unrated request is `rated` False)."""
        level = req.risk.get("level") if risk_mod.is_rated(req.risk) else None
        hidden = req.mode == "env" and self._script_not_visible(req.mode, req.spec)
        return aopts_mod.view(req.mode, req.spec, req.names, req.client["id"], level, self.grant_target(req), hidden)

    def grant_texts(self, req, always=False):
        """(kinds, {kind: covers label}, {kind: second-tap question}) for the timed options (`always`: the Always
        options) a card or app offers on `req`; the dashboard card and the approver apps show the same words."""
        kinds, _why = self.always_kinds(req) if always else self.grant_kinds(req)
        if not kinds:
            return [], {}, {}
        if req.mode == "sudo":
            machine = sudo_mod.machine_label(req)
            return kinds, {grants_mod.RISK_KIND: sudo_mod.grant_label(machine)}, {
                grants_mod.RISK_KIND: sudo_mod.grant_confirm(machine)}
        v = self.grant_view(req)
        where = aopts_mod.where_label(v["target"], self.host_names_by_fp()) if v["target"] else None
        with self._cfg_lock:
            is_ssh = any((self.cfg["secrets"].get(n) or {}).get("ssh") for n in req.names)
        labels = {k: aopts_mod.covers_label(k, v["family"], req.names, level=v["level"], where=where,
                                            is_ssh_key=is_ssh, target=v["target"]) for k in kinds}
        # a timed `any` covers env scripts the broker cannot read, whatever this request is (S2); an Always never does
        hidden = not is_ssh and not always
        when = None if always else "the chosen time"
        confirm = {k: aopts_mod.confirm_text(k, labels[k], when, hidden, v["family"]) for k in kinds
                   if aopts_mod.confirm_text(k, labels[k], when, hidden, v["family"])}
        return kinds, labels, confirm

    def grant_kinds(self, req):
        """([timed kinds a card for `req` offers], reason when none), in display order: `risk` (up to this request's
        rating; a rated request whose script, if any, the broker can read) and `any` (everything). On a root command
        `risk` is a root grant (every root command from this machine; root commands are always rated high)."""
        if not self.grants_cfg["enabled"]:
            return [], "time-boxed grants are off"
        if req.mode == "sudo":
            self._end_root_grants()
            return self._root_grant_kinds(req)
        if req.mode in grants_mod.HOST_MODES:
            self._end_root_grants()     # a host grant whose client lost the right ends here, audited
        why = self._lasting_problem(req)
        if why:
            return [], why
        out = self._lasting_kinds(req, grants_mod.offered_kinds(self.grants_cfg))
        if not out:
            return [], "no timed grant can be made from this request"
        return out, ""

    def always_kinds(self, req):
        """([Always kinds a card for `req` offers], reason when none): the same two kinds as the timed ones, without
        an expiry, for the requesting client. Not on a root command, not on a script the broker cannot read, and only
        while risk.auto_approve_max (this client's) is not `none`; a web call or run-with-secret only in a mode the
        credential's auto_modes enable; a remote command or SSH login only on a pinned or verified host (an SSH login
        also only to a server on the key's allowed hosts)."""
        if req.mode == "sudo":
            return [], "no standing approval can cover a root command"
        why = self._lasting_problem(req)
        if why:
            return [], why
        cid = req.client["id"]
        if self.auto_max_for(cid) == "none":
            return [], "auto-approve is off (risk.auto_approve_max none)"
        if self._script_not_visible(req.mode, req.spec):
            return [], "the script text is not visible, so env requests like this always prompt"
        if req.mode in ("http", "env"):
            with self._cfg_lock:
                off = [n for n in req.names
                       if req.mode not in self._effective_auto_modes(self.cfg["secrets"].get(n) or {}, cid)]
            if off:
                return [], (f"{_MODE_LABEL.get(req.mode, req.mode)} requests are not enabled for auto-approval "
                            "(auto_modes)")
        if req.mode in grants_mod.HOST_MODES and self.grant_target(req) is None:
            return [], ("this login's server is not verified, so an Always could not be pinned to it"
                        if req.mode == "ssh_sign" else "the host key is not pinned for this host")
        if req.mode == "ssh_sign":
            fp = sshrules_mod.identity(req.spec)[0]
            with self._cfg_lock:
                barred = [n for n in req.names if not self._host_allowed_now(self.cfg["secrets"].get(n) or {}, fp)]
            if barred:      # as for an SSH host rule: never a dormant Always for a server the key may not use now
                return [], "this server is not on the key's allowed hosts"
        out = self._lasting_kinds(req, list(grants_mod.OFFERED_KINDS))
        if not out:
            return [], "no Always can be made from this request"
        return out, ""

    def _lasting_problem(self, req):
        """Why no lasting approval (timed or Always) can be made from `req`, or None."""
        if self._internal_hit(req.names) is not None:
            return "this credential is internal"
        if self._ssh_ask(req):
            return "this key asks for every ssh signature"
        if aopts_mod.family(req.mode, req.spec) is None:
            return ("storing a credential always needs a fresh approval" if req.mode in ("http", "store")
                    else "this kind of request is approved once")
        if self.client_never_auto(req.client["id"]):
            return "this client is set to never auto-approve"
        if req.mode == "exec":
            return self._exec_grant_problem(req)
        return None

    def _lasting_kinds(self, req, allowed):
        """Of `allowed`, the kinds `req` can make: `risk` needs a real rating, a script the broker can read and, on
        an SSH login or a remote command, a verified host to pin it to (with none, only `any` and its confirmation:
        a `risk` grant there would cover every login with the key, unconfirmed)."""
        v = self.grant_view(req)
        pinned = req.mode not in grants_mod.HOST_MODES or v["target"] is not None
        return [k for k in grants_mod.OFFERED_KINDS if k in allowed
                and (k != grants_mod.RISK_KIND or (v["rated"] and not v["hidden"] and pinned))]

    def _root_grant_problem(self, cid):
        """Why client `cid` can neither be offered nor keep a root grant right now, or None. The same limits as
        every timed grant (timed_grants.enabled, timed_grants.kinds, timed_grants.max_risk: a root command is always
        rated high), then the root-command settings (sudo.enabled, sudo.timed_grants, sudo.clients) and the client
        itself (active, not set to never auto-approve)."""
        c = self.grants_cfg
        if not c["enabled"]:
            return "time-boxed grants are off"
        if grants_mod.ROOT_KIND not in c["kinds"]:
            return "timed_grants.kinds does not include root"
        if not risk_mod.auto_ok("high", c["max_risk"]):
            return f"timed_grants.max_risk is {c['max_risk']}, and a root command is always rated high"
        if not self.sudo_cfg["enabled"]:
            return "root commands are off (sudo.enabled)"
        if not self.sudo_cfg["timed_grants"]:
            return "timed approvals for root commands are off (sudo.timed_grants)"
        if not cid or cid not in self.sudo_cfg["clients"]:
            return "only an enrolled machine on sudo.clients can have a root grant"
        if not self.clients.is_active(cid):
            return "this client was revoked"
        if self.client_never_auto(cid):
            return "this client is set to never auto-approve"
        return None

    def _end_root_grants(self):
        """Revoke, for good, every root grant whose client may no longer have one (_root_grant_problem): a client
        taken off sudo.clients, root grants turned off, the cap or kind list changed; and every host grant whose
        client may no longer have one (_host_grant_problem): a client revoked or set to never auto-approve, taken off
        exec.clients, remote commands or host grants turned off. Each is audited grant_revoked with the reason, so
        turning a setting back on never revives one. Called wherever root or host grants are offered, used or
        listed, and by the grant sweeper."""
        for g in self.grants.active():
            kind = g.get("kind")
            if kind == grants_mod.ROOT_KIND:
                why = self._root_grant_problem(g["client"])
            elif kind == grants_mod.HOST_KIND:
                why = self._host_grant_problem(g["mode"], g["client"])
            else:
                continue
            if why is None:
                continue
            gone = self.grants.revoke(g["id"])
            if gone is not None:
                self.log("grant_revoked", kind="timed", grant_id=gone["id"], secrets=gone["secrets"], scope=kind,
                         grant_kind=kind, mode=gone["mode"], rule_client=gone["client"],
                         **({"grant_target": gone["target"]} if gone.get("target") else {}),
                         created_by=gone["created_by"], revoked_by="broker", reason=why,
                         left_s=max(0, int(gone["expires_at"] - time.time())))

    def _host_grant_problem(self, family, cid):
        """Why client `cid` can neither be offered nor keep a host grant for `family` (exec or ssh_sign) right now,
        or None: timed grants or the `host` kind turned off, remote commands turned off or the client taken off
        exec.clients (an exec grant), the client revoked or set to never auto-approve. The operator's
        timed_grants.max_risk is checked on each use instead (_grant_claim), as for every timed grant."""
        c = self.grants_cfg
        if not c["enabled"]:
            return "time-boxed grants are off"
        if grants_mod.HOST_KIND not in c["kinds"]:
            return "timed_grants.kinds does not include host"
        if not cid or cid == clients_mod.ANY:
            return "a host grant is for one enrolled client"
        if family == "exec":
            if not self.exec_cfg["enabled"]:
                return "remote commands are off (exec.enabled)"
            if cid not in self.exec_cfg["clients"]:
                return "this client may no longer make remote command requests (exec.clients)"
        if not self.clients.is_active(cid):
            return "this client was revoked"
        if self.client_never_auto(cid):
            return "this client is set to never auto-approve"
        return None

    def _root_grant_kinds(self, req):
        """(["risk"], "") when a root command's card may offer a root grant (every root command from this machine for
        N minutes: the `risk` kind at high, which every root command is), else ([], why). Only an enrolled client
        allowed to make root requests."""
        why = self._root_grant_problem(req.client["id"])
        return ([], why) if why else ([grants_mod.RISK_KIND], "")

    @staticmethod
    def _exec_grant_problem(req):
        """Why a timed grant cannot be made from this remote command (None when it can). Takes no lock, so
        decide_via may call it while it holds the request lock."""
        if req.spec.get("probe") != "ready" or req.spec.get("host_state"):
            return "the host key is not pinned for this host, so every command on it asks"
        if not req.spec.get("host_fp"):
            return "the host key is not pinned for this host, so every command on it asks"
        return None

    def active_grants(self):
        """Active grants (with seconds left; None for an Always). Timed grants only while timed grants are on."""
        on = self.grants_cfg["enabled"]
        return [{**g, "left_s": self.grants.left_s(g)} for g in self.grants.active()
                if on or grants_mod.is_always(g)]

    def host_names_by_fp(self):
        """{host key fingerprint: [names]} from every SSH key's known_hosts lines (display only)."""
        out = {}
        with self._cfg_lock:
            items = list(self.cfg["secrets"].values())
        for sc in items:
            raw = ((sc.get("_meta") or {}).get("ssh_hosts") or {}).get("known_hosts") or []
            for fp, names in sshkey.parse_known_hosts(raw).items():
                have = out.setdefault(fp, [])
                have.extend(n for n in names if n not in have)
        return out

    def grant_covers_label(self, g):
        """Plain words for what a time-boxed grant covers (Policies pages, Clients tab, apps)."""
        kind, mode = g.get("kind", "any"), g["mode"]
        if kind == grants_mod.ROOT_KIND:
            c = self.clients.get(g["client"]) or {}
            who = f"client {c.get('name') or 'unknown'} ({g['client']})"
            return (f"every root command from {who}, through its root helper, whatever the command; "
                    "each one is recorded in the audit log")
        where = aopts_mod.where_label(g.get("target"), self.host_names_by_fp()) if g.get("target") else None
        if kind == grants_mod.HOST_KIND:
            c = self.clients.get(g["client"]) or {}
            return (aopts_mod.covers_label(kind, mode, g["secrets"], where=where)
                    + f", from client {c.get('name') or 'unknown'} ({g['client']}); each one is recorded in the "
                    "audit log")
        if kind == "any" and mode not in (aopts_mod.ANY_FAMILY,):
            # a grant migrated from before the approval options keeps its one mode (and, for web reads, its methods)
            return standing_mod.covers_label(mode, "read" if g.get("methods") else "any")
        with self._cfg_lock:
            is_ssh = any((self.cfg["secrets"].get(n) or {}).get("ssh") for n in g["secrets"])
        if kind == "exact" and g.get("bounds"):
            return "sessions within this exact request's hosts, methods and limits"
        if kind in ("any", grants_mod.RISK_KIND):
            label = aopts_mod.covers_label(kind, g.get("origin"), g["secrets"], level=g.get("max_risk"), where=where,
                                           is_ssh_key=is_ssh, target=g.get("target"))
            if grants_mod.is_always(g):
                label += " (Always: until revoked; never a script the broker cannot read)"
            return label
        return aopts_mod.covers_label(kind, mode, g["secrets"], level=g.get("max_risk"), where=where)

    def standing_by_credential(self):
        """(per_credential, shared): the standing approvals split by where they are shown. A row belongs to a
        credential's page only when its set of secret names is exactly one credential that exists in the catalog;
        every other row (two or more names, or a name that is gone) is shared and carries `orphan` (True when a
        name is missing from the catalog)."""
        with self._cfg_lock:
            known = set(self.cfg["secrets"])
        per, shared = {}, []
        for r in self.standing_rows():
            names = set(r["names"])
            if len(names) == 1 and next(iter(names)) in known:
                per.setdefault(next(iter(names)), []).append(r)
            else:
                shared.append({**r, "orphan": bool(names - known)})
        return per, shared

    def config_rules_for(self, name):
        """The `auto_approve` config rules that name this credential (a pair rule is listed for each of its names)."""
        return [r for r in self.auto_rules if name in r["secrets"]]

    def shared_config_rules(self):
        """Config rules that stay on the Policies tab: two or more credentials, or a credential that is gone
        (those carry `orphan`)."""
        with self._cfg_lock:
            known = set(self.cfg["secrets"])
        return [{**r, "orphan": bool(r["secrets"] - known)} for r in self.auto_rules
                if len(r["secrets"]) >= 2 or r["secrets"] - known]

    def standing_rows(self):
        """Every standing approval for the Policies pages, soonest-expiring first, then
        Always, then legacy whole-credential allows. Each row: kind (timed|always|
        legacy), id, name (legacy), secrets, mode, scope, covers, expires_at (None =
        never), left_s, created_by, created_at (epoch or UTC text; localtime.tag shows it), modes (legacy). A row
        from the grant store (a timed grant or an Always grant) has `grant` True; an older standing approval has none."""
        rows = []
        self._end_root_grants()
        for g in self.active_grants():
            rows.append({"kind": "always" if grants_mod.is_always(g) else "timed", "id": g["id"], "secrets": g["secrets"], "names": list(g["secrets"]),
                         "mode": g["mode"],
                         "client": g["client"], "scope": g.get("kind", "any"), "grant_kind": g.get("kind"),
                         "covers": self.grant_covers_label(g),
                         "expires_at": g["expires_at"], "left_s": g["left_s"],
                         "created_by": g["created_by"], "created_at": g["created_at"],
                         "minutes": g["minutes"], "grant": True})
        with self._cfg_lock:
            secrets_now = sorted(self.cfg["secrets"].items())
        internal = self._internal_secrets()[0]
        internal_tag = lambda n: " (internal: summary key)" if n in internal else ""  # noqa: E731
        for name, sc in secrets_now:
            for e in sc.get("standing") or []:
                off = e["mode"] not in self._effective_auto_modes(sc, e.get("client") if e.get("client", clients_mod.ANY) != clients_mod.ANY
                                                                   else None)
                covers = standing_mod.covers_label(e["mode"], e["scope"], e.get("scripts"), max_risk=e.get("max_risk"))
                rows.append({"kind": "always", "id": e["id"], "secrets": [name + internal_tag(name)], "names": [name],
                             "mode": e["mode"],
                             "client": e.get("client", clients_mod.ANY), "scope": e["scope"], "covers": covers
                             + (" (not active: mode not enabled)" if off else ""),
                             "expires_at": None, "left_s": None, "created_by": e["created_by"],
                             "created_at": e["created_at"]})
        for name, sc in secrets_now:
            if sc.get("approval", "prompt") != "allow":
                continue
            ch = sc.get("approval_changed") or {}
            at = ch.get("at") or ""
            modes = ", ".join(_MODE_LABEL.get(m, m) for m in self._auto_modes(sc)) or "none"
            rows.append({"kind": "legacy", "id": "", "name": name, "secrets": [name + internal_tag(name)], "names": [name],
                         "mode": None,
                         "client": clients_mod.ANY, "scope": "any", "covers": f"whole credential, any method, any covered mode ({modes})",
                         "expires_at": None, "left_s": None, "created_by": ch.get("by") or "",
                         "created_at": at})
        rows.sort(key=lambda r: (r["kind"] != "timed", r["expires_at"] or 0))     # stable: Always grants first
        return rows

    def _persist_standing(self, name, entries, user):
        """Write the Always list into the credential's broker metadata in the vault
        (the same path as _persist_approval); an empty list removes the field. The
        live catalog entry is updated at the same time."""
        sc = self.cfg["secrets"][name]
        meta = {**sc["_meta"], "standing_changed": {"by": user, "at": standing_mod.iso(time.time())}}
        if entries:
            meta["standing"] = standing_mod.serialize(entries)
        else:
            meta.pop("standing", None)
        self.backend.set_meta(sc["_item"], meta)
        self._cfg_gen += 1              # a refresh that read the vault before this write must not swap in
        sc["_meta"] = meta
        if entries:
            sc["standing"] = [dict(e) for e in entries]
        else:
            sc.pop("standing", None)

    def _add_always(self, name, mode, scope, by, client=clients_mod.ANY, scripts=None, req_client=None,
                    max_risk=None):
        """Create (or find) an Always approval for one client (or `*` = any client). Returns
        (status, entry): created | exists | cap | backend | failed | revoked. One entry per (credential,
        mode, client): a broader method scope replaces a narrower one; a narrower one is
        already covered. A rule for any client also covers a client-scoped request. `max_risk` is the
        approval's own risk ceiling (None: risk.auto_approve_max); an existing approval with a lower one
        does not cover the new one. The new one replaces only the same client's approvals it fully covers
        (scope, ceiling and script binding); any other is kept beside it, never merged into it, so no
        approval ends up broader than what a human confirmed."""
        def _rank(r):
            return risk_mod.rank(r) if r in risk_mod.LEVELS else -1
        with self._cfg_lock:
            if ((req_client is not None and not self.clients.is_active(req_client))
                    or (client != clients_mod.ANY and not self.clients.is_active(client))):
                return "revoked", None
            if self._is_cred_busy([name]) or name not in self.cfg["secrets"]:
                return "failed", None
            sc = self.cfg["secrets"][name]
            entries = [dict(e) for e in sc.get("standing") or []]
            for e in entries:
                if (e["mode"] == mode and (e["scope"] == "any" or e["scope"] == scope)
                        and e.get("client", clients_mod.ANY) in (client, clients_mod.ANY)
                        and e.get("scripts") in (None, scripts)     # an unbound one covers a bound one
                        and _rank(e.get("max_risk")) >= _rank(max_risk)):
                    return "exists", e
            # a new rule replaces the same client's rules it covers: all of them when it is
            # unbound, only the one bound to the same scripts when it is bound
            kept = [e for e in entries if not (e["mode"] == mode
                                               and e.get("client", clients_mod.ANY) == client
                                               and (scope == "any" or e["scope"] == scope)
                                               and _rank(max_risk) >= _rank(e.get("max_risk"))
                                               and (scripts is None or e.get("scripts") == scripts))]
            if len(kept) >= standing_mod.MAX_STANDING:
                return "cap", None
            if not self._backend_can("set_meta"):
                return "backend", None
            taken = {e["id"] for e in kept} | {g["id"] for g in self.grants.active()}
            sid = secrets.token_hex(4)
            while sid in taken:
                sid = secrets.token_hex(4)
            entry = {"id": sid, "secrets": [name], "mode": mode, "scope": scope, "expires_at": None,
                     "created_by": by, "created_at": standing_mod.iso(time.time())}
            if client != clients_mod.ANY:
                entry["client"] = client
            if scripts is not None:
                entry["scripts"] = scripts
            if max_risk is not None:
                entry["max_risk"] = max_risk
            try:
                self._persist_standing(name, kept + [entry], by)
            except (OSError, ValueError, KeyError, BackendError):
                return "failed", None
        return "created", entry

    def _rule_client(self, req, rule_scope):
        """The client scope a rule made from this request's card gets: only the requesting
        client unless the approver explicitly chose any client."""
        return clients_mod.ANY if rule_scope == "any" else req.client["id"]

    def _always_create(self, req, actor, channel, who, rule_scope="client", bound=False):
        """Create the Always approval a human asked for on this request's card. Never
        raises; sets req.always: applied | exists | not applied: <why>. The request
        itself is approved whatever happens here."""
        ok, why = self.always_allow_eligibility(req)
        if not ok:
            req.always = f"not applied: {why}"
            self.audit("policy_change_refused", req, reason=why, **who)
            return
        scope = grants_mod.scope_for(req.mode, req.spec)
        rc = self._rule_client(req, rule_scope)
        scripts = None
        if bound:
            scripts = standing_mod.script_binding(req.spec) if req.mode == "env" else None
            if scripts is None:
                req.always = "not applied: this request has no script text to bind to"
                self.audit("policy_change_refused", req, reason="no_script_to_bind", **who)
                return
        max_risk = standing_mod.new_max_risk(req.risk["level"] if req.risk else None,
                                             self.auto_max_for(req.client["id"]))
        status, e = self._add_always(req.names[0], req.mode, scope, actor, rc, scripts,
                                     req_client=req.client["id"], max_risk=max_risk)
        if status == "created":
            req.always = "applied"
            self.audit("grant_created", req, kind="always", grant_id=e["id"], scope=e["scope"], rule_client=rc,
                       **({"max_risk": e["max_risk"]} if e.get("max_risk") else {}),
                       grant_mode=req.mode, expires_at=None, created_by=actor, channel=channel,
                       approver_peer=who.get("approver_peer"), approver_ip=who.get("approver_ip"),
                       **({"script_sha256": scripts["sha256"], "script_command": scripts["command"]}
                          if scripts else {}))
        elif status == "exists":
            req.always = "exists"
        elif status == "revoked":
            req.always = "not applied: this client was revoked"
            self.audit("policy_change_refused", req, reason="client_revoked", **who)
        elif status == "failed":
            req.always = "not applied: could not write the config file"
            self.audit("standing_change_failed", req, op="create", error="could not write the vault metadata",
                       **who)
        else:
            req.always = ("not applied: this credential has the maximum number of standing approvals"
                          if status == "cap" else "not applied: the vault backend cannot record this")
            self.audit("grant_refused", req, kind="always", reason=status, **who)

    def _grant_create(self, req, minutes, actor, channel, who, kind=grants_mod.RISK_KIND):
        """Create the lasting approval of `kind` (risk | any) a human asked for on this request's card or app: for
        `minutes`, or Always when `minutes` is None. Always for the requesting client only. Never raises; the request
        is approved whatever happens here. On a root command the `risk` kind is a root grant."""
        always = minutes is None
        kinds, why = self.always_kinds(req) if always else self.grant_kinds(req)
        if kind not in kinds:
            self.audit("grant_refused", req, kind="always" if always else "timed", grant_kind=kind,
                       reason=why or "kind_not_offered", **who)
            if always:
                req.always = f"not applied: {why or 'not offered'}"
            return
        if req.mode == "sudo":
            return self._root_grant_create(req, minutes, actor, channel, who)
        v = self.grant_view(req)
        fam = v["family"]
        fields = {"target": v["target"]}
        if kind == grants_mod.RISK_KIND:
            fields["max_risk"] = v["level"]
        g = self.grants.add(req.names, minutes, kind, aopts_mod.ANY_FAMILY, actor, channel, req.id,
                            client=req.client["id"], origin=fam,
                            check=lambda: self.clients.is_active(req.client["id"]) and not self._is_cred_busy(req.names),
                            **fields)
        if g is None or g == "cap":
            why = ("cap" if g == "cap" else "this client was revoked" if not self.clients.is_active(req.client["id"])
                   else "credential is being modified")
            self.audit("grant_refused", req, kind="always" if always else "timed", grant_kind=kind, reason=why,
                       **who)
            if always:
                req.always = f"not applied: {why}"
            return
        extra = {}
        if g.get("target"):
            extra["grant_target"] = g["target"]
        if g.get("max_risk"):
            extra["grant_max_risk"] = g["max_risk"]
        if kind == "any" and not always and not any((self.cfg["secrets"].get(n) or {}).get("ssh") for n in req.names):
            extra["grant_covers_hidden_scripts"] = True     # a timed `any` covers env scripts the broker cannot read
        if always:
            req.always = "applied"
            req.always_grant = self.grant_covers_label(g)
        elif channel in ("dashboard", "link", "app", "push", "telegram", "ha"):
            # keyed on the approver identity (allowed_user) whatever the channel: the app's actor is "app:<user>",
            # and every reader (web push, the card, the apps' default_minutes) asks for allowed_user
            self.grant_prefs.remember(self.cfg.get("allowed_user"), g["minutes"])
        self.audit("grant_created", req, kind="always" if always else "timed", grant_kind=kind, grant_id=g["id"],
                   scope=kind, rule_client=g["client"], grant_mode=g["mode"], **extra,
                   grant_minutes=g["minutes"], expires_at=g["expires_at"], created_by=actor, channel=channel,
                   approver_peer=who.get("approver_peer"), approver_ip=who.get("approver_ip"))

    def _root_grant_create(self, req, minutes, actor, channel, who):
        """Make a root grant from an approved root command: every root command from this request's enrolled client
        (through its root helper) for `minutes`, never another machine and never any other kind of request. The audit
        record says exactly that, with the deadline."""
        cid = req.client["id"]
        g = self.grants.add([], minutes, grants_mod.ROOT_KIND, grants_mod.ROOT_MODE, actor, channel, req.id,
                            client=cid, target=grants_mod.ROOT_TARGET, origin=grants_mod.ROOT_MODE,
                            check=lambda: self.clients.is_active(cid) and cid in self.sudo_cfg["clients"])
        if g is None or g == "cap":
            why = "cap" if g == "cap" else "this client was revoked or may no longer run root commands"
            self.audit("grant_refused", req, kind="timed", grant_kind=grants_mod.ROOT_KIND, reason=why, **who)
            return
        if channel in ("dashboard", "link", "app", "push", "telegram", "ha"):
            self.grant_prefs.remember(self.cfg.get("allowed_user"), g["minutes"])
        until = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(g["expires_at"]))
        self.audit("grant_created", req, kind="timed", grant_kind=grants_mod.ROOT_KIND, grant_id=g["id"],
                   scope=grants_mod.ROOT_KIND, rule_client=g["client"], grant_mode=g["mode"],
                   grant_covers=(f"{sudo_mod.grant_label(sudo_mod.machine_label(req))}; client id {cid}; "
                                 f"expires {until}"),
                   grant_minutes=g["minutes"], expires_at=g["expires_at"], created_by=actor, channel=channel,
                   approver_peer=who.get("approver_peer"), approver_ip=who.get("approver_ip"))

    def _root_grant_claim(self, req):
        """Approve a root command from a root grant for its own enrolled client. Only a root grant covers a root
        command, and a root grant covers nothing else (approvalopts.covers_root). The grant_used record carries the
        exact command line. Returns True when the request was finished here."""
        self._end_root_grants()         # a grant whose client may no longer have one ends here, audited
        cid = req.client["id"]
        if self._root_grant_kinds(req)[0] != [grants_mod.RISK_KIND]:
            return False
        for g in self.grants.candidates([], cid):
            ok, reason = aopts_mod.covers_root(g, req.mode, cid)
            if not ok:
                continue
            with self._lock:
                if req.status != "pending":
                    return False
                req.status = "deciding"
            left = self.grants.left_s(g)
            self.audit("grant_used", req, kind="timed", grant_kind=grants_mod.ROOT_KIND, grant_id=g["id"],
                       scope=grants_mod.ROOT_KIND, grant_minutes=g.get("minutes"), grant_left_s=left,
                       **sudo_mod.audit_command(req.spec["argv"]))
            self._release_by_policy(req, grant_id=g["id"], grant_left_s=left)
            return True
        return False

    def _grant_claim(self, req):
        """Approve `req` from a time-boxed grant (approval options 2-4), narrowest kind first: exact, ceiling, any;
        this client's own before any-client ones. Checked and claimed under the decision lock, so a human decision
        and a grant never both act. A grant that does not cover is audited `grant_skipped` with its reason. The
        operator's `timed_grants.max_risk` caps every kind. Returns True when the request was finished here."""
        if self._internal_hit(req.names) is not None:
            return False
        if self.client_never_auto(req.client["id"]) or self._ssh_ask(req):
            return False                # set after the grant was made: it asks, as its card would now
        v = self.grant_view(req)
        if v["family"] is None:
            return False
        if v["family"] in grants_mod.HOST_MODES:
            self._end_root_grants()     # a host grant whose client lost the right ends here, audited
        timed_on = self.grants_cfg["enabled"]
        cid = req.client["id"]
        always_on = self.auto_max_for(cid) != "none"
        if v["family"] in ("http", "env"):
            with self._cfg_lock:
                always_on = always_on and all(req.mode in self._effective_auto_modes(self.cfg["secrets"].get(n) or {},
                                                                                       cid) for n in req.names)
        cap = self.grants_cfg["max_risk"]
        for g in self.grants.candidates(req.names, cid):
            forever = grants_mod.is_always(g)
            if not (always_on if forever else timed_on):
                continue                # Always off for this client or mode (auto_approve_max, auto_modes); timed off
            ok, reason = aopts_mod.covers(g, v)
            ceiling = g.get("max_risk") or cap         # the grant's own ceiling when that is what failed
            if ok and not forever and not risk_mod.auto_ok(v["level"], cap):
                ok, reason, ceiling = False, "risk", cap    # the operator's cap failed: say so (review N1)
            if not ok:
                if reason in ("names", "mode"):
                    continue            # a grant for another kind of use: not worth a line per request
                self.audit("grant_skipped", req, kind="always" if forever else "timed", grant_kind=g.get("kind"),
                           reason=reason,
                           grant_id=g["id"], scope=g.get("kind"), grant_mode=g["mode"], risk_level=v["level"],
                           **({"max_risk": ceiling} if reason == "risk" else {}))
                continue
            limits = None
            if v["family"] in ("http_session", "ws_session"):
                limits = (aopts_mod.grant_limits(g, v) if g.get("bounds") is not None
                          else (req.spec["ttl_s"], req.spec["max_calls"]))
                if limits is None:
                    continue
            with self._lock:
                if req.status != "pending":
                    return False
                req.status = "deciding"
                if limits is not None:
                    req.spec["final"] = limits
            left = self.grants.left_s(g)
            # a remote command approved by a grant is audited with exactly what runs: the full command (scrubbed of
            # obvious secrets), or a script's size and SHA-256 (its text is in the request's details)
            extra = exec_mod.audit_command(req.spec) if req.mode == "exec" else {}
            if g.get("target"):
                extra["grant_target"] = g["target"]
            self.audit("grant_used", req, kind="always" if forever else "timed", grant_kind=g.get("kind"),
                       grant_id=g["id"], scope=g.get("kind"), grant_minutes=g.get("minutes"), grant_left_s=left,
                       **extra)
            if req.mode in ("session", "ws_message"):
                self._release_and_finish(req, dict(via="policy", grant_id=g["id"], grant_left_s=left))
            else:
                self._release_by_policy(req, grant_id=g["id"], grant_left_s=left)
            return True
        return False

    def _standing_claim(self, req):
        """Approve `req` from a standing approval: an Always approval (checked against risk.auto_approve_max, or
        its own higher max_risk; a missing verdict counts as high), then a time-boxed grant (_grant_claim). Called
        from create() for requests no credential-wide policy already approved. Returns True when the request was
        claimed and finished here. An Always that does not apply is audited (grant_skipped) and grants are tried."""
        if req.mode in standing_mod.ALWAYS_MODES:
            level = req.risk["level"] if req.risk else "high"
            hidden = self._script_not_visible(req.mode, req.spec)
            cid = req.client["id"]
            g = self._standing_find(req)
            if g is not None:
                ceiling = self._always_ceiling(g, cid)
                skip = None
                with self._lock:
                    if hidden:
                        skip = "script_not_visible"
                    elif req.mode not in self._effective_auto_modes(self.cfg["secrets"][req.names[0]], cid):
                        skip = "auto_modes"
                    elif not grants_mod.covers(g, req.mode, req.spec):
                        skip = "script" if g.get("scripts") is not None else "method"
                    elif not risk_mod.auto_ok(level, ceiling):
                        skip = "risk"
                    elif req.status != "pending":
                        return False
                    else:
                        req.status = "deciding"
                if skip:
                    extra = {"max_risk": ceiling} if skip == "risk" else {}
                    self.audit("grant_skipped", req, kind="always", reason=skip, grant_id=g["id"], scope=g["scope"],
                               grant_mode=g.get("mode"), risk_level=level, **extra)
                else:
                    self.audit("grant_used", req, kind="always", grant_id=g["id"], scope=g["scope"],
                               grant_minutes=None, grant_left_s=None)
                    self._release_by_policy(req, grant_id=g["id"], grant_left_s=None)
                    return True
        return self._grant_claim(req)

    def _standing_find(self, req):
        """The Always approval for exactly this request's secret and mode, preferring one that covers it by scope
        and by risk ceiling; None when there is none."""
        if len(req.names) != 1 or req.mode not in standing_mod.ALWAYS_MODES:
            return None
        sc = self.cfg["secrets"].get(req.names[0]) or {}
        # only this client's rules and rules for any client; this client's own are preferred
        mine = sorted((e for e in sc.get("standing") or []
                       if e["mode"] == req.mode
                       and e.get("client", clients_mod.ANY) in (req.client["id"], clients_mod.ANY)),
                      key=lambda e: e.get("client", clients_mod.ANY) == clients_mod.ANY)
        level = req.risk["level"] if req.risk else "high"
        fits = [e for e in mine if grants_mod.covers(e, req.mode, req.spec)]
        return next((e for e in fits if risk_mod.auto_ok(level, self._always_ceiling(e, req.client["id"]))),
                    fits[0] if fits else mine[0] if mine else None)

    def _always_ceiling(self, entry, cid):
        """The risk ceiling an Always is used under for client `cid` (standing.ceiling). An any-client
        approval's own max_risk does not lift a client that has its own auto_approve_max override: that
        operator-set per-client ceiling still governs it."""
        own_ok = (entry.get("client", clients_mod.ANY) != clients_mod.ANY
                  or "auto_approve_max" not in self.client_override(cid))
        return standing_mod.ceiling(entry, self.auto_max_for(cid), own_ok)

    def revoke_all_grants(self, user, peer=None, client_ip=None, client=None):
        """End every time-boxed grant at once (design 7.2), or every one made for client id `client`. Each is
        audited grant_revoked, then one grants_revoked_all line. Returns how many were active."""
        gone = self.grants.revoke_all(client)       # also while grants are off: ending one is always allowed
        now = time.time()
        for g in gone:
            self.log("grant_revoked", kind="timed", grant_id=g["id"], secrets=g["secrets"], scope=g.get("kind"),
                     grant_kind=g.get("kind"), mode=g["mode"], created_by=g["created_by"], revoked_by=user,
                     left_s=max(0, int(g["expires_at"] - now)), peer=peer, client_ip=client_ip, revoke_all=True)
        self.log("grants_revoked_all", count=len(gone), rule_client=client, revoked_by=user, peer=peer,
                 client_ip=client_ip)
        return len(gone)

    def revoke_grant(self, grant_id, user, peer=None, client_ip=None):
        """End a standing approval early (timed, or Always: removed from the vault
        metadata). Returns True when it was active, False when it was not, None when
        an Always could not be removed."""
        g = self.grants.revoke(grant_id)            # also while grants are off: ending one is always allowed
        if g is not None:
            forever = grants_mod.is_always(g)
            self.log("grant_revoked", kind="always" if forever else "timed", grant_id=g["id"], secrets=g["secrets"],
                     scope=g.get("kind"), grant_kind=g.get("kind"), mode=g["mode"], created_by=g["created_by"],
                     revoked_by=user, left_s=None if forever else max(0, int(g["expires_at"] - time.time())),
                     peer=peer, client_ip=client_ip, **({"grant_target": g["target"]} if g.get("target") else {}))
            return True
        with self._cfg_lock:
            for name, sc in self.cfg["secrets"].items():
                entries = sc.get("standing") or []
                e = next((x for x in entries if x["id"] == grant_id), None)
                if e is None:
                    continue
                try:
                    self._persist_standing(name, [x for x in entries if x is not e], user)
                except (OSError, ValueError, KeyError, BackendError) as err:
                    self.log("standing_change_failed", op="revoke", grant_id=e["id"], secrets=[name],
                             user=user, error=str(err)[:200])
                    return None
                self.log("grant_revoked", kind="always", grant_id=e["id"], secrets=[name], scope=e["scope"],
                         mode=e["mode"], created_by=e["created_by"], revoked_by=user, left_s=None,
                         peer=peer, client_ip=client_ip)
                return True
        return False

    def decide_push(self, rid, token, approve, user, peer=None, client_ip=None, grant=False):
        """Decision from a browser notification button: decide_via on the
        `push` channel. `grant`: the "Allow N min" button. Returns (http_status, req)."""
        return self.decide_via("push", rid, "approve" if approve or grant else "deny", user,
                               token=token or "", peer=peer, client_ip=client_ip, notify_grant=grant)

    def _release_and_finish(self, req, who):
        if req.mode == "ws_message":
            try:
                result = self._ws_message_send(req, who)
            except sessions_mod.SessionError as e:
                self._finish(req, "failed", error=f"message not sent: {e}", **who)
                return
            except Exception as e:  # noqa: BLE001 -- the request must always settle; class only
                self._finish(req, "failed", error=f"message not sent: {type(e).__name__}", **who)
                return
            self._finish(req, "approved", result=result, **who)
            return
        if req.mode == "session":
            try:
                result = self._session_open(req, who)
            except sessions_mod.SessionOpenError as e:
                self._finish(req, "failed", error=f"session not opened: {e}", **who)
                return
            except Exception as e:  # noqa: BLE001 -- the request must always settle; class only
                self._finish(req, "failed", error=f"session not opened: {type(e).__name__}", **who)
                return
            self._finish(req, "approved", result=result, **who)
            return
        if req.mode == "credential":
            if not self.clients.is_active(req.client["id"]):
                self._finish(req, "failed", error="this client was revoked", **who)
                return
            try:
                result = self._credential_store(req, who)
            except Exception as e:  # noqa: BLE001 -- the request must always settle; never repeat the value
                self._finish(req, "failed", error=self._credential_error(e), **who)
                return
            self._finish(req, "approved", result=result, **who)
            return
        if req.mode == "plan":
            try:
                result = self._plan_activate(req, who)
            except Exception as e:  # noqa: BLE001 -- the card must always settle; a class only
                self._finish(req, "failed", error=f"plan not started: {type(e).__name__}", **who)
                return
            self._finish(req, "approved", result=result, **who)
            return
        if req.mode == "rules":
            if not self.clients.is_active(req.client["id"]):
                self._finish(req, "failed", error="this client was revoked", **who)
                return
            try:
                result = self._apply_rules_proposal(req, who)
            except Exception as e:  # noqa: BLE001 -- the proposal must always settle
                self._finish(req, "failed", error=f"apply failed: {type(e).__name__}", **who)
                return
            self._finish(req, "approved", result=result, **who)
            return
        if req.mode == "guidance":
            if not self.clients.is_active(req.client["id"]):
                self._finish(req, "failed", error="this client was revoked", **who)
                return
            try:
                result = self._apply_proposal(req, who)
            except Exception as e:  # noqa: BLE001 -- the proposal must always settle
                self._finish(req, "failed", error=f"apply failed: {type(e).__name__}", **who)
                return
            self._finish(req, "approved", result=result, **who)
            return
        try:
            result = self._release(req)
        except Exception as e:  # noqa: BLE001 -- the request must always settle; a fixed label only
            self._finish(req, "failed", error=errclass.release_text(e), **who)
            return
        self._finish(req, "approved", result=result, **who)

    def _backend_can(self, capability):
        """True when the backend declares the optional capability (the only way the
        core asks; it never probes the backend's attributes)."""
        return capability in self.backend.capabilities

    def warm_backend(self):
        """Pre-unlock the backend in the background; never raises."""
        if not self._backend_can("warm"):
            return
        fn = self.backend.warm

        def run():
            t0 = time.time()
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                self.log("backend_error", error=str(e)[:200])
            else:
                self.log("backend_ready", duration_ms=int((time.time() - t0) * 1000))
        threading.Thread(target=run, daemon=True).start()

    def _create_item(self, name, sp, by):
        """Create a credential from a validated store spec (`_validate_store`): ONE atomic vault write
        holding the item, its value and its broker metadata (the catalog entry), then the live entry.
        Nothing to roll back and no second place to keep in sync. Shared by `asb store` and the
        Credentials tab, so both create the same thing."""
        stamp = {"by": by, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        meta = {"name": name, "vars": sp.get("vars") or {sp["var"]: {"field": sp["field"]}},
                "allowed_hosts": sp["allowed_hosts"], "approval": "prompt", "created": stamp}
        if sp.get("ssh"):
            meta.update(ssh=True, ssh_public_key=sp["ssh_public_key"])   # stored as an ssh_key item
        self.backend.put(sp["item"], sp["field"], sp["value"], create=True, meta=meta)
        self._install_created(name, sp["item"], meta)

    def _create_login_item(self, name, sp, login, by):
        """A login from the Credentials tab as a real Login item: ONE atomic create holding the username,
        the password, the allowed hosts as its websites and the broker metadata (as `_credential_store` does
        for a login credential request). Each variable is one of the item's own fields."""
        stamp = {"by": by, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        meta = {"name": name, "vars": {v: {"field": ref["key"]} for v, ref in sp["vars"].items()},
                "allowed_hosts": sp["allowed_hosts"], "approval": "prompt", "created": stamp}
        self._entry(sp["item"], meta)       # refuse, before writing, what the catalog would not read back
        self.backend.create_login(sp["item"], login["username"], login["password"],
                                  uri=[f"https://{h}" for h in sp["allowed_hosts"]], meta=meta)
        self._install_created(name, sp["item"], meta)

    def _install_created(self, name, item, meta):
        """The live catalog entry of an item just created with `meta`."""
        _, entry = self._entry(item, meta)
        self._guard_entry_hosts(name, entry)
        with self._cfg_lock:
            self._cfg_gen += 1
            self.cfg["secrets"] = {**self.cfg["secrets"], name: entry}

    def _store(self, req):
        """Write the credential to the vault; a create also writes its catalog entry."""
        sp = req.spec
        name, by = req.names[0], req.approver or "unknown"
        t0 = time.time()
        if sp["op"] == "create":
            self._create_item(name, sp, by)
        elif sp.get("hosts_after") is not None:
            return self._store_hosts(req)
        elif sp.get("tls_change") is not None:
            return self._store_tls(req)
        else:
            value = sp["value"]
            if sp.get("key"):                       # one key of a multi-value field
                try:
                    value = structured.set_key(self.backend.get(sp["item"], sp["field"]),
                                               sp["key"], value)
                except structured.StructuredError as e:
                    raise BackendError(str(e)) from None
            self.backend.put(sp["item"], sp["field"], value, create=False, keep_previous=True)
        self.audit("stored", req, duration_ms=int((time.time() - t0) * 1000))
        out = {"name": name, "op": sp["op"], "item": sp["item"], "field": sp["field"]}
        if sp.get("vars"):
            out["vars"] = sorted(sp["vars"])
        return {"stored": out}

    def _store_hosts(self, req):
        """Apply an approved host change: the credential's metadata and, for a Login, its websites.

        The change is made against what the VAULT holds now (not only the cached catalog), and it counts as done
        only once a fresh read of the vault shows the new hosts: the agent is told "updated" only when the
        credential really may now be used against them. The write also moves `_cfg_gen`, so a catalog refresh
        that read the vault before this write cannot swap the old hosts back into memory afterwards."""
        sp = req.spec
        name, by = req.names[0], req.approver or "unknown"
        t0 = time.time()
        with self._cfg_lock:
            sc = self.cfg["secrets"].get(name)
            if sc is None or sorted(sc.get("allowed_hosts") or []) != sp["hosts_before"]:
                raise BackendError("the credential's hosts changed since this was requested; ask again")
            stored = self._vault_meta(sc["_item"])
            base = stored if stored is not None else sc["_meta"]       # None: adopted, no broker metadata yet
            if _host_list(base.get("allowed_hosts")) != sp["hosts_before"]:
                raise BackendError("the credential's hosts changed since this was requested; ask again")
            meta = {**base, "name": name, "allowed_hosts": sp["hosts_after"],
                    "hosts_changed": {"by": by, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}
            _, entry = self._entry(sc["_item"], meta)        # refuse a result the catalog would not accept
            if self._backend_can("edit_item"):
                self.backend.edit_item(sc["_item"], meta=meta, add_hosts=sp["add_hosts"],
                                       remove_hosts=sp["remove_hosts"])
            else:
                self.backend.set_meta(sc["_item"], meta)
            self._cfg_gen += 1      # a refresh that read the vault before this write must not swap the old hosts in
            after = self._vault_meta(sc["_item"])
            if after is None or _host_list(after.get("allowed_hosts")) != sp["hosts_after"]:
                self.log("hosts_change_not_kept", secret=name)
                raise BackendError("the vault did not keep the host change")
            entry["approval_changed"] = sc.get("approval_changed")
            for k in ("approval_changed", "standing"):
                if sc.get(k) is None:
                    entry.pop(k, None)
                else:
                    entry[k] = sc[k]
            self.cfg["secrets"] = {**self.cfg["secrets"], name: entry}
        self.audit("stored", req, duration_ms=int((time.time() - t0) * 1000), hosts_added=sp["add_hosts"],
                   hosts_removed=sp["remove_hosts"], hosts=sp["hosts_after"])
        return {"stored": {"name": name, "op": "update", "item": sp["item"], "field": sp["field"],
                           "hosts": list(entry["allowed_hosts"])}}

    def _store_tls(self, req):
        """Apply an approved TLS pin change (see `_validate_tls_change`), the way `_store_hosts` applies a host
        change: against what the VAULT holds now, refused if the credential's pins, verification or hosts changed
        since it was asked, and done only once a fresh read of the vault shows the new pins."""
        sp = req.spec
        tc = sp["tls_change"]
        name, by = req.names[0], req.approver or "unknown"
        t0 = time.time()
        stale = "the credential's TLS pin or hosts changed since this was requested; ask again"

        def state(meta):
            return (tlspin_mod.pin_list(meta.get("tls_fingerprint")), meta.get("tls_verify", True) is not False,
                    _host_list(meta.get("allowed_hosts")))
        want = (tc["before"], tc["verify_before"], tc["hosts"])
        with self._cfg_lock:
            sc = self.cfg["secrets"].get(name)
            tls = (sc or {}).get("_tls") or {}
            if sc is None or (sorted(tls.get("fingerprint") or ()), tls.get("verify", True),
                              _host_list(sc.get("allowed_hosts"))) != want:
                raise BackendError(stale)
            # no fallback to the cached metadata: a pin change is only ever asked for a credential with broker
            # metadata (an adopted item has no pin and verifies the chain), so None means it was removed meanwhile
            base = self._vault_meta(sc["_item"])
            if base is None:
                raise BackendError(stale)
            try:
                if state(base) != want:
                    raise BackendError(stale)
            except ValueError:
                raise BackendError(stale) from None
            # a pin makes tls_verify false unnecessary (and ca drops both): the result is a pin set, or neither
            meta = {k: v for k, v in base.items() if k not in ("tls_fingerprint", "tls_verify")}
            if tc["mode"] == "pin":
                meta["tls_fingerprint"] = [tlspin_mod.show(f) for f in tc["after"]]
            meta.update(name=name, tls_changed={"by": by, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            _, entry = self._entry(sc["_item"], meta)        # refuse a result the catalog would not accept
            if self._backend_can("edit_item"):
                self.backend.edit_item(sc["_item"], meta=meta)
            else:
                self.backend.set_meta(sc["_item"], meta)
            self._cfg_gen += 1      # a refresh that read the vault before this write must not swap the old pins in
            after = self._vault_meta(sc["_item"])
            try:
                kept = (after is not None and "tls_verify" not in after
                        and state(after) == (tc["after"], True, tc["hosts"]))
            except ValueError:
                kept = False
            if not kept:
                self.log("tls_change_not_kept", secret=name)
                raise BackendError("the vault did not keep the TLS pin change")
            for k in ("approval_changed", "standing"):
                if sc.get(k) is None:
                    entry.pop(k, None)
                else:
                    entry[k] = sc[k]
            self.cfg["secrets"] = {**self.cfg["secrets"], name: entry}
        self.audit("stored", req, duration_ms=int((time.time() - t0) * 1000), pins_before=tc["before"],
                   pins_after=tc["after"], tls_mode=tc["mode"])
        return {"stored": {"name": name, "op": "update", "item": sp["item"], "field": sp["field"],
                           "tls": {"mode": tc["mode"], "pins": [tlspin_mod.show(f) for f in tc["after"]]}}}

    def _vault_meta(self, item):
        """The broker metadata the vault holds for `item` right now (a fresh catalog read), or None when the
        item carries none (adopted with defaults) or is not there."""
        for row in self.backend.catalog():
            if row.get("item") == item and isinstance(row.get("meta"), dict):
                return row["meta"]
        return None

    @staticmethod
    def _credential_error(exc):
        """The ONLY failure text a credential request ever carries (agent, approval page, history,
        audit, logs): the exception class name and the coarse backend class. FAIL CLOSED: exception
        text is never kept anywhere, because it could embed the entered value in a form no scrubber
        would catch. An operator who needs more reproduces against the backend."""
        cls = backend_base.error_class(exc)
        return f"store failed: {type(exc).__name__}" + (f" ({cls})" if cls and cls != "other" else "")

    def _credential_store(self, req, who):
        """Create the vault item for a credential request: ONE atomic backend create holding
        the value and its broker metadata, then the live catalog entry. A login becomes a real
        Login item (username and password fields) where the backend can create one; otherwise it
        keeps its two values as one JSON note (see structured.py), exposed as two variables by key."""
        fin, sec = req.spec["final"], req.spec["secret"]
        if fin.get("replace"):
            return self._credential_replace(req, fin, sec, who)
        if fin.get("ws_change"):
            return self._credential_ws_apply(req, fin, who)
        if fin.get("oauth2_login"):
            return self._credential_oauth2_store(req, fin, sec, who)
        name = fin["name"]
        by = req.approver or "unknown"
        t0 = time.time()
        meta = self._credential_meta(fin, by)
        value = (json.dumps({"username": sec["username"], "password": sec["password"]})
                 if fin["kind"] == "login" else sec["token"])
        if len(value.encode()) > MAX_STORE_VALUE:
            raise ValueError(f"value is larger than {MAX_STORE_VALUE} bytes")
        self.audit("credential_provided", req, approver=by, cred_kind=fin["kind"], cred_mode=fin["cred_mode"],
                   hosts=fin["hosts"], no_hosts=fin["no_hosts"], var_names=sorted(fin["vars"].values()),
                   requested_name=req.names[0], edited=sorted(
                       k for k, same in (("name", name == req.names[0]),
                                         ("hosts", fin["hosts"] == req.spec.get("hosts")),
                                         ("cred_mode", fin["cred_mode"] == req.spec["cred_mode"])) if not same),
                   value_bytes=len(value.encode()), ws=fin.get("ws") is not None,
                   **{k: v for k, v in who.items() if k == "channel"})
        if fin.get("real_login"):
            # the allowed hosts are the Login's websites, so they show (and can be edited) in a vault client
            self.backend.create_login(fin["item"], sec["username"], sec["password"],
                                      uri=[f"https://{h}" for h in fin["hosts"]], meta=meta)
            fin["field"] = "password"
        else:
            self.backend.put(fin["item"], fin["field"], value, create=True, meta=meta)
        _, entry = self._entry(fin["item"], meta)
        self._guard_entry_hosts(name, entry)
        with self._cfg_lock:
            self._cfg_gen += 1
            self.cfg["secrets"] = {**self.cfg["secrets"], name: entry}
        req.names = [name]
        self.audit("stored", req, op="create", item=fin["item"], field=fin["field"], hosts=fin["hosts"],
                   value_bytes=len(value.encode()), duration_ms=int((time.time() - t0) * 1000))
        return {"stored": {"name": name, "op": "create", "item": fin["item"], "field": fin["field"]}}

    def _credential_oauth2_store(self, req, fin, sec, who):
        """Create the vault item of a finished web sign-in: the four values as keys of one note and the oauth2
        setting, in ONE atomic create, then the live catalog entry. The access token is fresh: the first use does
        not refresh."""
        name, by, sp = fin["name"], req.approver or "unknown", req.spec
        t0 = time.time()
        meta = self._oauth2_meta(name, fin["hosts"], sp["vars"], sp["oauth2"], sp["token_url"], fin["public"], by)
        value = sec["value"]
        self.audit("credential_provided", req, approver=by, cred_kind="oauth2", cred_mode="http", hosts=fin["hosts"],
                   no_hosts=False, var_names=sorted(fin["vars"].values()), requested_name=name, edited=[],
                   value_bytes=len(value.encode()), ws=False, public_client=fin["public"],
                   **{k: v for k, v in who.items() if k == "channel"})
        _, entry = self._entry(name, meta)
        self._guard_entry_hosts(name, entry)
        self.backend.put(name, "notes", value, create=True, meta=meta)
        self.oauth2.hide(name, sec["hide"])
        self.oauth2.seed(name, sec["access"], sec["lifetime"])
        with self._cfg_lock:
            self._cfg_gen += 1
            self.cfg["secrets"] = {**self.cfg["secrets"], name: entry}
        self.audit("stored", req, op="create", item=name, field="notes", hosts=fin["hosts"],
                   value_bytes=len(value.encode()), duration_ms=int((time.time() - t0) * 1000))
        return {"stored": {"name": name, "op": "create", "item": name, "field": "notes"}}

    def _credential_ws_apply(self, req, fin, who):
        """Apply an approved WebSocket setup change through the Credentials editor's own save (one validator,
        the same audit event, vault first). It runs only if the credential's whole metadata is still what it was
        when the card was made (its hash, taken then): a change to its hosts, item or anything else meanwhile
        fails the request, so the human never approves a setup for a credential they did not see."""
        name, by = fin["name"], req.approver or "unknown"
        t0 = time.time()
        moved = "the credential changed since this was requested; ask again"
        if name not in self.cfg["secrets"] or name in self._internal_secrets()[0]:
            raise BackendError(moved)
        current = self.credential_stored_meta(name)
        if crededitor_mod.digest(current) != fin["meta_sha"] or current.get("ws") != fin["ws_before"]:
            raise BackendError(moved)
        new = {k: v for k, v in current.items() if k != "ws"}
        if fin["ws"] is not None:
            new["ws"] = fin["ws"]
        r = self.set_credential_meta(name, new, fin["meta_sha"], by, confirm_widen=True,
                                     peer=who.get("approver_peer"), client_ip=who.get("approver_ip"))
        if r["status"] != "saved":
            raise BackendError(moved if r["status"] == "conflict" else "could not save the WebSocket setup")
        self.audit("stored", req, op="ws", item=fin["item"], field=fin["field"], hosts=fin["hosts"],
                   duration_ms=int((time.time() - t0) * 1000))
        return {"stored": {"name": name, "op": "ws", "item": fin["item"], "field": fin["field"]}}

    def _credential_replace(self, req, fin, sec, who):
        """Write the human's new value over ONE existing value, as an approved update does: the old
        value is kept as previous_value, and nothing else about the credential changes. It runs only
        if the credential still maps that variable to the same item, field and key the card showed."""
        name, var, value = fin["name"], fin["var"], sec["token"]
        by = req.approver or "unknown"
        t0 = time.time()
        internal = self._internal_secrets()[0]
        with self._cfg_lock:
            sc = self.cfg["secrets"].get(name)
            ref = (sc or {}).get("vars", {}).get(var)
            moved = (sc is None or ref is None or name in internal or sc.get("ssh")
                     or (ref["item"], ref.get("field") or "auto", ref.get("key")) !=
                     (fin["item"], fin["field"], fin["key"]))
        if moved:
            raise BackendError("the credential changed since this was requested; ask again")
        if len(value.encode()) > MAX_STORE_VALUE:
            raise ValueError(f"value is larger than {MAX_STORE_VALUE} bytes")
        self.audit("credential_provided", req, approver=by, replace=True, var_names=[var],
                   requested_name=name, value_bytes=len(value.encode()),
                   **{k: v for k, v in who.items() if k == "channel"})
        if fin["key"]:                              # one key of a multi-value field
            try:
                value = structured.set_key(self.backend.get(fin["item"], fin["field"]), fin["key"], value)
            except structured.StructuredError as e:
                raise BackendError(str(e)) from None
        self.backend.put(fin["item"], fin["field"], value, create=False, keep_previous=True)
        self.audit("stored", req, op="replace", item=fin["item"], field=fin["field"], hosts=fin["hosts"],
                   value_bytes=len(sec["token"].encode()), duration_ms=int((time.time() - t0) * 1000))
        return {"stored": {"name": name, "op": "replace", "item": fin["item"], "field": fin["field"]}}

    def _release_by_policy(self, req, **extra):
        """Release a request that policy approved (an `auto_approve` rule, a standing approval, `approval: allow`) and
        settle it, on its own thread. The upstream call can take a minute or more; it must not hold the agent's
        `POST /v1/requests` open (a client gives up after 40 to 60 s and reports a connection error while the broker
        goes on to finish the call). The POST answers at once ("approved": nobody is being waited for) and the result
        reaches the client through its poll, as for a request a human approved. The caller has already moved the
        request out of `pending`, so no human can decide it meanwhile. `extra` is added to the settling event."""
        req.auto = True

        def run():
            try:
                result = self._release(req)
            except Exception as e:  # noqa: BLE001 -- the request must always settle; a fixed label only
                self._finish(req, "failed", error=errclass.release_text(e), via="policy", **extra)
            else:
                self._finish(req, "approved", result=result, via="policy", **extra)
        threading.Thread(target=run, daemon=True).start()

    def _release(self, req):
        if not self.clients.is_active(req.client["id"]):
            raise BackendError("this client was revoked")
        if req.mode == "credential":    # stored only by _credential_store, after a human decision
            raise BackendError("credential requests are stored only by a human decision")
        if req.mode in ("guidance", "rules"):   # applied only by _apply_proposal / _apply_rules_proposal, after a human decision
            raise BackendError("proposals are applied only by a human decision")
        if req.mode == "plan":          # started only by _plan_activate, after a human decision
            raise BackendError("plans are started only by a human decision")
        if req.mode == "session":       # opened only by _session_open, after a human decision
            raise BackendError("sessions are opened only by a human decision")
        if req.mode == "ws_message":    # sent only by _ws_message_send, after a human decision
            raise BackendError("held WebSocket messages are sent only by a human decision")
        if req.mode == "sudo":          # there is no value: the approval itself is the answer
            return {"approved": True}
        if req.mode == "exec":          # runs the approved text over ssh; the result is the answer (see take_result)
            return self._exec_run(req)
        if req.mode == "store":
            return self._store(req)
        if req.mode == "ssh_sign":
            return self._ssh_sign(req)
        if req.mode == "http" and req.spec.get("download"):
            return self._download_ticket(req)       # no upstream call, no vault read: the relay does both
        env = self._read_env(req)
        if req.mode == "env":
            return {"env": env}
        if req.session is not None:
            return self._session_http(req, env)
        t0 = time.time()
        cat = presented = None
        try:
            out = _do_http(req.spec, env, self._tls_policy(req.names), self.dest_guard,
                           self._dest_entries(req.names), secret_vals=self.secret_values(req.names, env))
        except masking.RefusedBody as e:
            self.audit("http_executed", req, upstream_status=e.status, response_bytes=0,
                       refused=e.refused, duration_ms=int((time.time() - t0) * 1000))
            raise errclass.ReleaseFailed(e.label) from None
        except Exception as e:  # noqa: BLE001 -- the text of an exception here can hold a filled value
            cat, presented = errclass.classify(e), errclass.pin_mismatch_fp(e)
        if cat is not None:     # raised outside the handler: nothing is chained to the original exception
            self.audit("http_failed", req, error=errclass.public(cat), reason_class=cat)   # reason: operator only
            raise errclass.ReleaseFailed(cat, presented)
        over = out.pop("_over_budget", False)
        self.audit("http_executed", req, masked_over_budget=over, upstream_status=out["status"],
                   response_bytes=out["body_bytes"], duration_ms=int((time.time() - t0) * 1000))
        if req.spec.get("store_as"):
            return self._mint(req, out)
        return {"http": out}

    def _mint(self, req, out):
        """`--store-as`: take the named value from the response, store it as a NEW credential, and return the
        response with that value masked. Fails closed: when no value is stored (not found, not a 2xx answer, a
        name taken meanwhile, a vault error) the headers and body are withheld, because they may hold the new
        value where the agent did not point. The value is never logged, audited or returned."""
        sa = req.spec["store_as"]
        value, why = _mint_value(sa, out)
        stored = None
        if value is not None:
            sp = {"op": "create", "value": value, "allowed_hosts": list(sa["hosts"]), "var": sa["var"],
                  "item": sa["item"], "field": sa["field"]}
            t0 = time.time()
            try:
                self._validate_store([sa["name"]], sp)
                self._create_item(sa["name"], sp, req.approver or "unknown")
            except ValueError:
                why = "the credential name or vault item is taken now"
            except Exception as e:  # noqa: BLE001 -- a backend error's text could hold the value: class only
                why = "the vault write failed"
                self.log("mint_store_failed", secret=sa["name"], error=type(e).__name__)
            else:
                stored = {"name": sa["name"], "op": "create", "hosts": sp["allowed_hosts"], "vars": [sp["var"]]}
                self.audit("stored", req, op="create", created=sa["name"], hosts=sp["allowed_hosts"],
                           item=sp["item"], field=sp["field"], value_bytes=sp["value_bytes"],
                           duration_ms=int((time.time() - t0) * 1000))
        if stored is None or "body" not in out:
            # nothing stored, or a binary body that cannot be masked: only the status goes back
            out.pop("body_b64", None)
            out.update(headers={}, body="", body_bytes=0, body_withheld=True)
        else:
            masker = masking.get_masker([value])
            out["headers"] = {k: masker.mask(v) for k, v in out["headers"].items()}
            if out.get("truncated"):
                # a body cut at the cap can end inside the value, where masking would miss the partial copy
                out.update(body="", body_bytes=0, body_withheld=True)
            else:
                out["body"] = masker.mask(out["body"])
                out["body_bytes"] = len(out["body"].encode("utf-8"))
        if stored is None:
            self.audit("mint_not_stored", req, created=sa["name"], reason=why)
            return {"http": out, "store_error": f"{sa['name']} was not created: {why}"}
        return {"http": out, "stored": stored}

    def _download_ticket(self, req):
        """Release a plain http or session download: a single-use ticket instead of the upstream call. A session
        call was charged against max_calls when it was made (`_session_call`); it is not charged again."""
        if req.session is not None:
            with req.session.lock:                  # revoked, closed or past its deadline: the fixed ended error
                sessions_mod._alive(req.session, self.sessions_clock)
            stored = {"kind": "session", "names": list(req.names), "spec": dict(req.call_spec),
                      "session": req.download_sid}
        else:
            stored = {"kind": "http", "names": list(req.names), "spec": dict(req.spec)}
        return self.issue_download(req, stored)

    def _download_abandoned(self, stored):
        """An issued ticket dropped unredeemed: nothing was sent, so a plan's reserved use is given back and its
        in-flight slot freed (both idempotent), and a session's call is given back."""
        m = stored.get("match") if stored.get("kind") == "plan" else None
        if m is not None:
            m.refund()
            m.release()
        if stored.get("kind") == "session":
            self.refund_download_call(stored.get("session"))

    # -- the relay: GET /v1/requests/{id}/body ------------------------------------------------
    def serve_download(self, h, rid, client, ticket):
        """Redeem the download ticket of request `rid` for `client` and relay the upstream body on handler `h`
        (downloads.relay). Any ticket mismatch answers 404 `unknown request`. Once redeemed, the outcome is
        recorded on every path. Holds `_lock` only to redeem and to record: never while the upstream is
        contacted or the body moves, so the watchdog never sees a long download as a hang."""
        with self._lock:
            req = self._by_id.get(rid) if isinstance(rid, str) else None
            stored = None
            if (req is not None and req.client["id"] == client["id"] and req.mode == "http"
                    and req.spec.get("download")):
                stored = self.downloads.redeem(rid, client["id"], ticket, time.time())
        if stored is None:
            h.close_connection = True
            return _json(h, 404, {"error": "unknown request"})
        t0 = time.time()
        res = {"outcome": "upstream_error", "bytes": 0, "answered": False}
        try:
            self._relay_download(h, req, stored, res)
        except Exception:  # noqa: BLE001 -- never the exception's text; a fixed answer if nothing was sent yet
            if not res["answered"]:
                res["outcome"], res["answered"] = "upstream_error", True
                h.close_connection = True
                try:
                    _json(h, 502, {"error": "release failed: " + errclass.OTHER})
                except OSError:
                    pass
        finally:
            # audited before the outcome is settled: a client that moves on once it is told the outcome (the result
            # poll waits for settle) always finds the http_download_finished record already in the audit log
            try:
                self.audit("http_download_finished", req, outcome=res["outcome"], bytes=res["bytes"],
                           duration_ms=int((time.time() - t0) * 1000))
            finally:
                with self._lock:
                    self.downloads.record(rid, res["outcome"], res["bytes"], time.time())
                    self.downloads.settle(rid)      # the relay's finally (plan slot, session) has run

    def _relay_download(self, h, req, stored, res):
        """Make the stored call (kind http, session or plan; see downloads.Tickets.issue) and relay its body.
        Sets res["outcome"], res["bytes"] and res["answered"] (a response was started on `h`)."""
        kind, names, spec = stored["kind"], stored["names"], stored["spec"]
        m = stored.get("match") if kind == "plan" else None
        state = {"sent": False}         # a session call that never left the broker is not charged
        sent = False                    # the request may have left the broker: a plan's use is spent
        resp = None

        def fail(code, obj, outcome="upstream_error"):
            res["outcome"], res["answered"] = outcome, True
            h.close_connection = True
            try:
                _json(h, code, obj)
            except OSError:
                res["outcome"] = "client_gone"

        def ended_text():
            return planflow._RELEASE_TEXT["ended"] if m is not None else "this client was revoked"

        def stopped():
            """A plan, session or client a human (or the client's revocation, or its owner) ended. Not a deadline."""
            if not self.clients.is_active(cid):
                return True
            if m is not None and self.plans.stopped(m.plan_id):
                return True
            return sess is not None and self.download_stopped(sess)

        def failed(e):
            cat = errclass.classify(e)
            return fail(502, {"error": errclass.release_text(e)},
                        "upstream_timeout" if cat == errclass.TIMEOUT else "upstream_error")

        cid = req.client["id"]
        sess = live = None
        # A refusal at pickup (access ended, or the request no longer matches) is `refused`, not a server failure;
        # a vault read that fails stays `upstream_error`.
        try:
            if not self.clients.is_active(cid):
                return fail(403, {"error": ended_text()}, "refused")
            if kind == "session":
                try:
                    sess = self.download_session(stored["session"], req.client["id"])
                except sessions_mod.SessionError as e:
                    return fail(e.http, {"error": str(e), "code": e.code}, "refused")
                self.download_started(sess)
            if m is not None:
                if self.plans.time_left(m.plan_id) is None:
                    return fail(403, {"error": planflow._RELEASE_TEXT["ended"]}, "refused")
                live = self._plan_live(names[0])
                if live is None:
                    return fail(502, {"error": "release failed: " + errclass.VAULT})
            try:
                env = self._read_env(req)
            except Exception as e:  # noqa: BLE001 -- class only
                return failed(e)
            finish = session_info = None
            secret_vals = self.secret_values(names, env)
            try:
                if kind == "session":
                    sc = self.cfg["secrets"].get(names[0]) or {}
                    r, finish = sessions_mod.prepare_http(
                        sess, spec, env, set(sc.get("allowed_hosts") or []), lambda: self.sessions_clock(), state,
                        secret_env_values=secret_vals)
                elif m is not None:
                    done = plans_mod.substitute(stored["frozen"], env, m.rule, self.plans_cfg, live["vars"])
                    r = urllib.request.Request(done.url, data=done.body or None, method=done.method,
                                               headers=dict(done.headers))
                    plans_mod.assert_sent_is_matched(done, r)
                else:
                    r = _http_request(spec, env)
            except sessions_mod.SessionError as e:
                return fail(e.http, {"error": str(e), "code": e.code}, "refused")
            except plans_mod.NoMatch:
                return fail(403, {"error": planflow._RELEASE_TEXT["nomatch"]}, "refused")
            except Exception as e:  # noqa: BLE001 -- a filled value broke the request: class only
                return failed(e)
            opener = _opener_for(self._tls_policy(names), self.dest_guard, self._dest_entries(names))
            # Liveness immediately before sending (the vault read above can take seconds), as the in-memory paths:
            # a revoked client, or a plan revoked, closed or out of time in that window stops the call unsent.
            if not self.clients.is_active(cid) or (m is not None and self.plans.time_left(m.plan_id) is None):
                return fail(403, {"error": ended_text()}, "refused")
            sent = True
            try:
                try:
                    resp = opener.open(r, timeout=downloads_mod.READ_TIMEOUT_S)
                except urllib.error.HTTPError as e:
                    resp = e                # an error status (or an unfollowed redirect) is relayed as a body
            except Exception as e:  # noqa: BLE001 -- the text can hold a filled value: class only
                cat = errclass.classify(e)
                self.audit("http_failed", req, error=errclass.public(cat), reason_class=cat)
                return failed(e)
            status, msg = (resp.code if isinstance(resp, urllib.error.HTTPError) else resp.status), resp.headers
            self.audit("http_download_started", req, upstream_status=status,
                       content_length=downloads_mod.content_length(msg))
            # Re-check after the upstream answered (planflow's rule): a revoked client, or a plan revoked, closed or
            # out of time meanwhile, gets no response. Once a body byte is sent only a revoke or close stops it.
            if not self.clients.is_active(cid) or (m is not None and self.plans.stopped(m.plan_id)):
                return fail(403, {"error": ended_text()}, "revoked")
            if m is not None and self.plans.time_left(m.plan_id) is None:
                return fail(403, {"error": ended_text()}, "refused")
            if finish is not None:          # the jar and the captures, from the headers, before any body byte
                try:            # a session that ended while the upstream answered gets no response (in-memory rule)
                    masker, out_headers, info = finish(msg, None, recheck=True)
                    session_info = {"captured": info["captured"], "missing": info["missing"],
                                    "calls_left": max(0, sess.max_calls - sess.calls),
                                    "expires_in": max(0, int(sess.expires - self.sessions_clock()))}
                except sessions_mod.SessionError as e:
                    return fail(e.http, {"error": str(e), "code": e.code},
                                "revoked" if sess.end_reason in ("revoked", "closed") else "refused")
            else:
                masker = masking.get_masker(list(dict.fromkeys(secret_vals + list(self.dest_guard.mask_values))))
                out_headers = {k: masker.mask(v) for k, v in msg.items()
                               if k.lower() not in ("set-cookie", "set-cookie2")}
            try:
                masking.check_encoding(msg.items())     # every item, repeats included
            except masking.RefusedBody as e:
                return fail(502, {"error": "release failed: " + e.label}, "encoded_response")
            res["answered"] = True
            res["outcome"], res["bytes"] = downloads_mod.relay(
                h, resp, masking.StreamScanner(masker), self.downloads_cfg["max_bytes"], out_headers, status,
                alive=lambda: not stopped(), on_complete=lambda n: self._record_complete(req.id, n),
                session_info=session_info)
        finally:
            if resp is not None:
                try:
                    resp.close()            # the upstream connection ends with the relay, whatever the outcome
                except Exception:  # noqa: BLE001
                    pass
            if sess is not None:
                self.download_done(sess)
            if not sent and kind == "session" and not state["sent"]:
                # it never left the broker: not charged, but metered and audited (as the in-memory session call)
                self.refund_download_call(stored["session"])
                if sess is not None:
                    host = sessions_mod._origin(spec["url"])[1][:sessions_mod.MAX_HOST_LOG] or None
                    self._log_refusal(sess.pid, session=sess.pid, reason_class="presend", client_id=cid,
                                      client_name=req.client["name"], method=str(spec["method"])[:16], host=host)
                    self._meter_refusal(sess)
            if m is not None:
                if not sent:
                    m.refund()
                m.release()

    def _record_complete(self, rid, n):
        """Every data byte of `rid`'s download has been written: record `complete` with that count before the
        terminating chunk goes out (Ruling V). serve_download's own record then finds nothing running; it settles
        the outcome once the relay's bookkeeping is done, and only then does a waiting result poll answer."""
        with self._lock:
            self.downloads.record(rid, "complete", n, time.time(), settled=False)

    def issue_download(self, req, stored):
        """Store `stored` (see downloads.Tickets.issue) under a new ticket for `req`; the release result."""
        ticket = self.downloads.issue(req.id, req.client["id"], stored, time.time())
        self.audit("http_download_ticket", req, ticket_ttl_s=self.downloads.ttl_s)    # never the ticket
        return {"download": {"ticket": ticket}}

    def allowed_entries(self, name):
        """The allowed_hosts entries of one credential as the port rule reads them. With `ip_literal_any_port`
        (a migration aid), a bare IP-literal entry of a HUMAN-MANAGED catalog entry also matches any port
        (`ip:*`); a credential created through a store or credential request (it carries a `created` stamp)
        never gets that. Loopback and own addresses are not in the list at all (dropped at load), and the
        guard still refuses the broker's own listener ports and `own_ports` on every private address."""
        sc = self.cfg["secrets"].get(name) or {}
        ents = [str(h).lower() for h in sc.get("allowed_hosts") or ()]
        if self.cfg.get("ip_literal_any_port") is True and sc.get("_human"):
            for e in list(ents):
                h, p = destguard.split_entry(e)
                if h and p is None and destguard.parse_ip(h) is not None:
                    ents.append(f"{h}:*")
        return ents

    def _dest_entries(self, names):
        """The allowed_hosts entries every named credential shares: what the destination guard
        holds an IP-literal destination's port against."""
        sets = [set(self.allowed_entries(n)) for n in names]
        return sorted(set.intersection(*sets)) if sets else []

    def secret_values(self, names, env):
        """The values of `env` that response masking treats as secret: every variable of `names` except a
        username field and one marked "secret": false, plus the proxy secret. One rule for every path.
        Fails closed: a variable is left unmasked only when the catalog, read now, still holds it under one of
        `names` as not secret, so a credential renamed, deleted or edited since `env` was read is masked whole."""
        public, secret = set(), set()
        cat = self.cfg["secrets"]
        for n in names:
            for var, ref in (cat.get(n) or {}).get("vars", {}).items():
                (secret if masking.var_is_secret(ref) else public).add(var)
        public -= secret                    # a name secret under any of the credentials stays masked
        return ([v for k, v in env.items() if k not in public] + list(self.dest_guard.mask_values)
                + self.oauth2.hidden_values(names))     # an oauth2 credential's broker-only values

    def _read_env(self, req):
        """{VAR: value} for the request's secrets, read from the vault (audited as secret_read)."""
        env, raw = {}, {}
        for n in req.names:
            if n not in self.cfg["secrets"]:
                raise BackendError(f"{n} is no longer in the vault catalog")
            for var, ref in self.cfg["secrets"][n]["vars"].items():
                src = (ref["item"], ref.get("field") or "auto")
                if src not in raw:                  # one vault read per item/field
                    raw[src] = self.backend.get(*src)
                try:
                    env[var] = (structured.get(raw[src], ref["key"]) if ref.get("key")
                                else raw[src])
                except structured.StructuredError as e:
                    raise BackendError(f"{var}: {e}") from None
            self.audit("secret_read", req, secret=n, vars=sorted(self.cfg["secrets"][n]["vars"]))
            sc = self.cfg["secrets"][n]
            if sc.get("_oauth2"):           # only ever inside an approved use: the refresh needs no prompt of its own
                opener = _opener_for(self._tls_policy([n]), self.dest_guard, self._dest_entries([n]))
                self.oauth2.ensure(n, sc, env, self.backend, opener,
                                   lambda event, **f: self.audit(event, req, **f))
                hidden = oauth2_mod.internal_vars(sc)
                self.oauth2.hide(n, [env[v] for v in hidden if v in env])     # still masked in every response
                for var in hidden:
                    env.pop(var, None)      # broker-only: never filled into a request, never handed to env mode
        return env

    def _ssh_sign(self, req):
        name = req.names[0]
        sc = self.cfg["secrets"].get(name)
        if sc is None or not sc.get("ssh"):
            raise BackendError(f"{name} is no longer an ssh key in the vault catalog")
        (var, ref), = sc["vars"].items()
        pem = self.backend.get(ref["item"], ref.get("field") or "auto")
        self.audit("secret_read", req, secret=name, vars=[var])
        try:
            key = sshkey.load_private(structured.get(pem, ref["key"]) if ref.get("key") else pem)
            if sshkey.public_line(key) != sc["ssh_public_key"]:
                raise BackendError(f"{name}: the vault key no longer matches ssh_public_key")
            sig = sshkey.sign(key, req.spec["data"], req.spec["flags"])
        except (sshkey.SshKeyError, structured.StructuredError) as e:
            raise BackendError(f"{name}: {e}") from None
        self.audit("ssh_signed", req, ssh_fingerprint=req.spec["fingerprint"])
        return {"ssh_signature": base64.b64encode(sig).decode()}

    def wait(self, rid, timeout):
        req = self._by_id.get(rid)
        if req is None:
            return None
        end = time.monotonic() + timeout
        req.done.wait(timeout)
        with self._lock:
            delivered = req.mode == "http" and req.spec.get("download") and req.status == "released"
        if delivered:
            # a delivered download ticket: the poll long-polls for the outcome while the transfer runs (a poll
            # that races the ticket's own delivery may get a null outcome; the client then asks again)
            self.downloads.wait_outcome(req.id, end - time.monotonic())
        with self._lock:
            self._expire_locked()
        return req

    def take_result(self, req, peer=None):
        """Return the client-facing view; secret values are handed out once."""
        if req.mode in ("guidance", "rules"):
            # labels only, and repeatable: the agent may poll the outcome more than once
            with self._lock:
                # while the entries are being applied (`deciding`) the agent still sees pending
                st = "pending" if req.status == "deciding" else req.status
                out = {"status": st, "error": req.error}
                if st != "pending" and req.result is not None:
                    out[req.mode] = {k: list(v) for k, v in req.result.items()}
                    # why each failed entry failed, as a class in plain words (never the vault's error text)
                    if req.result.get("failed"):
                        out[req.mode]["reasons"] = proposals_mod.reasons(req.result["failed"], req.gclasses)
            return out
        if req.mode == "ws_message":
            # what was sent (counts, never the frame): repeatable, so a lost response cannot read as a failure
            with self._lock:
                st = "pending" if req.status == "deciding" else req.status
                if st in ("approved", "released"):
                    first, req.status = req.status == "approved", "released"
                    out = {"status": "approved", **(req.result or {})}
                else:
                    first, out = False, {"status": st, "error": req.error}
            if first:
                self.audit("delivered", req, to_peer=peer, kind="ws_message_sent")
            return out
        if req.mode == "plan":
            # a plan id is an identifier, not a secret: repeatable, so a lost response costs nothing
            with self._lock:
                st = "pending" if req.status == "deciding" else req.status
                out = {"status": st, "error": req.error}
                if st in ("approved", "released") and req.result:
                    out["status"], out["plan"] = "approved", dict(req.result)
            return out
        with self._lock:
            if req.status == "approved":
                out, req.result = req.result, None
                req.status = "released"
                delivered = True
            else:
                delivered = False
        if delivered and req.mode == "http" and isinstance(out, dict) and "download" in out:
            self.audit("delivered", req, to_peer=peer, kind="download_ticket")
            return {"status": "approved", "download": dict(out["download"])}
        if delivered:
            self.audit("delivered", req, to_peer=peer, kind={"env": "env", "ssh_sign": "ssh_signature",
                                                             "credential": "stored", "session": "session",
                                                             "sudo": "approval", "ws_message": "ws_message_sent",
                                                             "exec": "exec_result"}.get(req.mode, "http_response"))
            # a remote command's result is `released` (the wire contract): the one delivery carries it
            return {"status": "released" if req.mode == "exec" else "approved", **(out or {})}
        if req.mode == "exec" and req.status == "deciding":
            return {"status": "running"}        # approved, and being run
        if req.status == "released" and req.mode == "http" and req.spec.get("download"):
            o = self.downloads.outcome(req.id)      # null until the relay has recorded and settled how it ended
            if o is not None:
                self.downloads.mark_read(req.id)
            return {"status": "released", "download_outcome": o}     # {"outcome", "bytes"} or null
        if req.status == "released":
            return {"status": "released"}
        if req.mode == "exec" and req.status == "pending" and req.spec.get("probe") == "checking":
            return {"status": "checking", "error": None}
        return {"status": req.status, "error": req.error}


def parse_trusted_proxies(config, key="trusted_proxies"):
    """`trusted_proxies`: CIDRs of reverse proxies whose X-Forwarded-For may name the real client for
    logging and per-source limits. ValueError (naming the field) when malformed. Never a trust input."""
    raw = config.get(key)
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 32:
        raise ValueError(f"{key} must be a list of up to 32 CIDRs")
    out = []
    for c in raw:
        try:
            if not isinstance(c, str):
                raise ValueError
            out.append(ipaddress.ip_network(c, strict=False))
        except (ValueError, TypeError):
            raise ValueError(f"{key}: not a CIDR: " + httpcheck.clip(c, 60)) from None
    return out


def parse_ip_safe(a):
    try:
        return ipaddress.ip_address(a)
    except ValueError:
        return None


def _placeholders(text):
    """The {{NAME}} names in `text`; any other {{...}} is literal text (see placeholders.py)."""
    return [p[1] for p in placeholders_mod.scan(text) if p[0] == placeholders_mod.PH]


def _mask(text, values):
    """Mask credential values (and their escaped, encoded and per-line forms) in `text`; see masking.py."""
    return masking.mask_values(text, values)


def _private_host(host):
    """True for addresses/names that only exist on a private network (an allowed_hosts `host:port` entry is judged
    by its host)."""
    h_, _ = destguard.split_entry(host)
    host = h_ if h_ is not None else host
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        pass
    h = host.lower()
    return "." not in h or h.endswith((".lan", ".local", ".internal", ".home.arpa", ".localdomain"))


def _opener_for(tls, guard, entries=None):
    """The opener for one outbound call: every connection goes through the destination guard
    (see destguard.py), nothing follows a redirect, no proxy is used."""
    return guard.opener(tls, entries)


def _fill(text, env):
    """Substitute {{NAME}} in ONE pass: a substituted value is never scanned again. A name the credential
    does not have stays as written (the request was checked against it when it was made)."""
    return "".join(p[1] if p[0] == placeholders_mod.LIT else env.get(p[1], p[2]) for p in placeholders_mod.scan(text))


def _do_http(spec, env, tls=None, guard=None, entries=None, secret_vals=None):
    req = _http_request(spec, env)
    return _exchange(req, list(env.values()) if secret_vals is None else secret_vals, tls, guard=guard, entries=entries)


def _http_request(spec, env):
    """The urllib request a plain http call sends: `spec` filled from `env` (InvalidRequest when a value breaks it)."""
    if spec.get("body_b64") is not None:
        data = base64.b64decode(spec["body_b64"])
    elif spec.get("body"):
        data = _fill(spec["body"], env).encode()
    else:
        data = None
    # one trailing newline of a credential is never part of a url or header value (a body keeps the value as is)
    henv = {k: masking.strip_one_newline(v) for k, v in env.items()}
    url = _fill(spec["url"], henv)
    headers = {k: _fill(v, henv) for k, v in spec["headers"].items()}
    # a filled value may be anything: one fixed label for every way it can break the request
    httpcheck.check_filled(url, headers, urllib.parse.urlsplit(spec["url"]).netloc)
    req = None
    try:
        req = urllib.request.Request(url, data=data, method=spec["method"], headers=headers)
    except ValueError:
        pass
    if req is None:
        raise errclass.InvalidRequest()
    return req


def _exchange(req, values, tls, strip_cookies=False, timeout=30, guard=None, entries=None):
    """Send one urllib request (never following a redirect) and return the masked response.
    Set-Cookie never reaches the agent in plain http mode (a session is the way to carry cookies). The body is
    masked BEFORE it is cut to MAX_RESPONSE_BYTES, and a straddling prefix of a secret is masked too."""
    if guard is None:
        guard = destguard.DestGuard.from_config({})
    masker = masking.get_masker(list(dict.fromkeys(list(values) + list(guard.mask_values))))   # the proxy secret once
    want = MAX_RESPONSE_BYTES + masker.margin
    try:
        with _opener_for(tls, guard, entries).open(req, timeout=timeout) as r:
            status, headers, body = r.status, dict(r.headers), r.read(want)
            every = list(r.headers.items())         # repeats included: the dict above keeps one of each
    except urllib.error.HTTPError as e:
        status, headers, body = e.code, dict(e.headers), e.read(want)
        every = list(e.headers.items())
    headers = {k: v for k, v in headers.items() if k.lower() not in ("set-cookie", "set-cookie2")}
    try:
        masking.check_encoding(every)
        shaped = masking.response_body(masker, body, MAX_RESPONSE_BYTES, want)
    except masking.RefusedBody as e:
        e.status = status           # for the operator audit; the caller refuses the call
        raise
    return {
        "status": status,
        "headers": {k: masker.mask(v) for k, v in headers.items()},
        **shaped,
        "_over_budget": masker.over_budget,       # popped by the caller: operator audit only, never the agent
    }


def _exchange_frozen(frozen, values, tls, timeout=30, guard=None, entries=None):
    """Send the frozen plan request EXACTLY as matched: its url, method, headers and body bytes."""
    req = urllib.request.Request(frozen.url, data=frozen.body or None, method=frozen.method,
                                 headers=dict(frozen.headers))
    plans_mod.assert_sent_is_matched(frozen, req)
    return _exchange(req, values, tls, strip_cookies=True, timeout=timeout, guard=guard, entries=entries)


# -- HTTP layer -------------------------------------------------------------
def _json(h, code, obj, headers=None, raw=None):
    raw = json.dumps(obj).encode() if raw is None else raw
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    if not any(k.lower() == "cache-control" for k in (headers or {})):
        h.send_header("Cache-Control", "no-store")      # every JSON answer is per caller and dynamic
    for k, v in (headers or {}).items():
        h.send_header(k, v)
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


_CSS = """
:root{color-scheme:light dark;--bg:#f5f7fa;--card:#fff;--fg:#1b2330;--muted:#5d6775;--line:#d5dbe3;
--accent:#3b6fe0;--link:#2f62d6;--ok:#1a7f37;--warn:#8a5a00;--bad:#b42318;--danger:#b42318;--dangerh:#912018;--okbg:#dcf5e3;--okfg:#166534;
--wbg:#fff3d1;--wfg:#8a5a00;--badbg:#fde8e7;--hov:#eef1f5;--seltint:#eaf0fc}
@media (prefers-color-scheme:dark){:root{--bg:#0e131a;--card:#171d26;--fg:#e7ecf2;--muted:#8d97a5;
--line:#2b3340;--accent:#3b6fe0;--link:#7aa2f7;--ok:#4ac26b;--warn:#e3b341;--bad:#f47067;--danger:#d93a2f;--dangerh:#b62324;--okbg:#12301c;--okfg:#4ac26b;
--wbg:#3a2a0a;--wfg:#e3b341;--badbg:#3d1418;--hov:#1f2631;--seltint:#1a2640}}
/* brand tokens: design v2 (one blue everywhere; buttons use --accent, text links --link for contrast) */
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:72rem;margin:0 auto;padding:1.25rem max(1rem,env(safe-area-inset-right,0px)) calc(3rem + env(safe-area-inset-bottom,0px)) max(1rem,env(safe-area-inset-left,0px))}
main.narrow>*{max-width:46rem}
/* Safe areas (iOS home-screen app): the header is opaque and padded below the status bar and clear of the
   notch, so the system glass blurs a solid colour. In a normal tab every inset is 0 and nothing changes. */
.top{background:var(--card);border-bottom:1px solid var(--line);
padding:env(safe-area-inset-top,0px) env(safe-area-inset-right,0px) 0 env(safe-area-inset-left,0px)}
.bar{display:flex;align-items:center;gap:.65rem;max-width:72rem;margin:0 auto;padding:.7rem 1rem}
.tabs{--edge:max(1rem,calc((100% - 72rem)/2 + 1rem));--edgel:max(var(--edge),env(safe-area-inset-left,0px));
--edger:max(var(--edge),env(safe-area-inset-right,0px))}
.logo{width:1.75rem;height:1.75rem;display:block;flex:none}
.brand{font-size:1.05rem}.who{margin-left:auto;color:var(--muted);font-size:.85rem}
.rl{margin-left:auto;display:inline-grid;place-items:center;min-height:2.25rem;width:2.25rem;padding:0;border-radius:.5rem;
color:var(--muted)}
.who+.rl{margin-left:.4rem}
.rl svg{width:1.15rem;height:1.15rem;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.signedout{position:sticky;top:0;z-index:25;display:flex;flex-wrap:wrap;align-items:center;gap:.5rem .8rem;border-left-color:var(--warn)}
.signedout .btn{margin-left:auto;min-height:2.75rem;padding-left:1.2rem;padding-right:1.2rem}
.tabs{background:var(--card);border-bottom:1px solid var(--line);display:flex;gap:1.4rem;padding:0 var(--edger) 0 var(--edgel);
overflow-x:auto}
.tabs a{display:flex;align-items:center;gap:.4rem;padding:.7rem 0 .6rem;margin-bottom:-1px;
border-bottom:2px solid transparent;color:var(--muted);text-decoration:none;font-weight:600;white-space:nowrap;
line-height:1.25rem}
.tabs a.on{color:var(--accent);border-bottom-color:var(--accent)}
.count{background:var(--accent);color:#fff;border-radius:99px;padding:0 .5rem;font-size:.75rem;line-height:1.1rem}
h1{font-size:1.25rem;margin:.1rem 0 .9rem}
h2{font-size:1.05rem;margin:0}
h3{font-size:.75rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:1.4rem 0 .5rem}
a{color:var(--link)}
small,.muted{color:var(--muted)}
.info{display:inline-grid;place-items:center;box-sizing:border-box;width:1.05rem;height:1.05rem;min-width:0;min-height:0;flex:none;padding:0;margin:0 .15rem;border:1px solid var(--muted);border-radius:50%;background:none;color:var(--muted);font:italic 700 .7rem/1 Georgia,serif;cursor:help;position:relative;vertical-align:baseline}
.info:hover::after,.info:focus::after{content:attr(data-tip);position:absolute;left:0;top:1.5rem;z-index:30;width:max-content;max-width:min(16rem,70vw);padding:.4rem .6rem;border:1px solid var(--line);border-radius:.4rem;background:var(--card);color:var(--fg);font:normal .8rem/1.3 system-ui,sans-serif;text-align:left;box-shadow:0 4px 14px #0003}
p,td,li{overflow-wrap:anywhere}
.sumtxt{overflow-wrap:anywhere;word-break:break-word;line-height:1.4}
.pill{display:inline-block;padding:0 .55rem;border-radius:99px;font-size:.75rem;font-weight:600;line-height:1.1rem;
white-space:nowrap}
.pill.ok{background:var(--okbg);color:var(--okfg)}.pill.warn{background:var(--wbg);color:var(--wfg)}
.pill.bad{background:var(--badbg);color:var(--bad)}.pill.plain{background:var(--hov);color:var(--muted)}
.decide-row{display:flex;gap:.6rem;margin:.9rem 0 .2rem}
.decide-row .btn{flex:1 1 0;min-width:0;min-height:3rem;font-size:1rem}
.auto{position:relative;display:flex;flex-wrap:wrap;align-items:center;gap:.4rem .5rem;margin:.7rem 0 0}
.auto .lbl{font-size:.85rem;color:var(--muted)}
.chips{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem}
.chip{display:inline-flex;align-items:center;font:inherit;font-weight:600;font-size:.82rem;min-height:2.1rem;
padding:.2rem .8rem;border-radius:99px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer;
list-style:none}
.chip:hover{background:var(--hov)}
.chip::-webkit-details-marker{display:none}
.chip.always,.chip.loud{border-color:var(--warn);color:var(--wfg);background:var(--wbg)}
.sname{margin:.4rem 0;padding:.4rem .6rem;border:1px solid var(--line,#ccc);border-radius:6px;font-size:.9rem}
.sname.bad{border-color:var(--bad,#b00020);background:var(--badbg,#fdecee)}
.sname label{display:block;margin-top:.3rem}
.chip.off{opacity:.55;cursor:help;border-style:dashed}
.chip[data-tip]:hover::after,.chip[data-tip]:focus::after{content:attr(data-tip);position:absolute;left:0;top:100%;z-index:30;
margin-top:.3rem;width:max-content;max-width:min(16rem,70vw);padding:.4rem .6rem;border:1px solid var(--line);
border-radius:.4rem;background:var(--card);color:var(--fg);font:normal .8rem/1.3 system-ui,sans-serif;text-align:left;
box-shadow:0 4px 14px #0003;font-weight:400}
details.alw{display:inline-block}
details.alw[open]>summary{border-style:dashed}
details.alw[open]>summary::after{display:none!important}
details.alw .confirm{margin-top:.4rem;max-width:100%;display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;font-size:.85rem;
padding:.5rem .6rem;border:1px solid var(--warn);border-radius:.5rem}
.scope{flex-basis:100%;margin:.1rem 0 0}
:is(.btn,.chip,button,summary):focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.btn,button{font:inherit;font-weight:600;font-size:.85rem;min-height:2.25rem;padding:.35rem .95rem;
border-radius:.5rem;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}
.btn:hover,button:hover{background:var(--hov)}
.btn.approve{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.approve:hover{filter:brightness(1.08)}
.btn.deny{background:var(--danger);border-color:var(--danger);color:#fff}
.btn.deny:hover{background:var(--dangerh);border-color:var(--dangerh)}
.ggo .deny2{order:-1}
.btn.sm,td button{min-height:1.8rem;padding:.15rem .65rem;font-size:.8rem}
[hidden]{display:none!important}
body:has(dialog[open]){overflow:hidden}
button:disabled{opacity:.6;cursor:default}
form.inline{display:inline}
.mform label{display:block;font-weight:600;font-size:.88rem;margin:.6rem 0 .2rem}
.mform input,.mform textarea{width:100%;box-sizing:border-box;font:inherit;padding:.4rem .55rem;border:1px solid var(--line);border-radius:.45rem;background:var(--bg);color:var(--fg)}
.mform textarea{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85rem}
details.card>summary{cursor:pointer;font-weight:600}
a.namelink{font-size:.82rem;white-space:nowrap}
code.fp{font-size:.75rem;word-break:break-all}
.kmismatch{margin:.3rem 0 .5rem;padding:.5rem .65rem;border-left:.3rem solid var(--danger);border-radius:.3rem;background:var(--badbg);color:var(--fg)}
td button{white-space:nowrap}
.card,.req{background:var(--card);border:1px solid var(--line);border-radius:.7rem;padding:1rem;margin:0 0 .8rem}
.card h2{margin-bottom:.4rem}
.reqhead{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}
.reqhead h2{font-size:1.15rem}.reqhead time{margin-left:auto;color:var(--muted);font-size:.8rem}
.facts{margin:.5rem 0 .3rem}
.rbadge{display:inline-block;font-size:.78rem;font-weight:700;padding:.1rem .6rem;border-radius:99px;color:#fff;
background:var(--muted)}
.rbadge.low{background:var(--ok);color:var(--card)}.rbadge.medium{background:var(--warn);color:var(--card)}.rbadge.high{background:var(--danger)}
.rbadge.assessing{background:var(--hov);color:var(--muted);font-weight:400}
.fdesc{font-size:1.05rem;line-height:1.4;margin:.45rem 0 .3rem;overflow-wrap:anywhere}
.aitag{display:inline-block;font-size:.68rem;font-weight:700;letter-spacing:.04em;padding:0 .35rem;border-radius:.25rem;
border:1px solid var(--accent);color:var(--accent);vertical-align:.12em}
.fmach{margin:.2rem 0;overflow-wrap:anywhere}.flab{color:var(--muted);font-size:.8rem;margin-right:.3rem}
details.adv{margin:.4rem 0}details.adv>summary{cursor:pointer;color:var(--muted);font-size:.85rem}
.risk{display:inline-flex;align-items:center;gap:.5rem;margin:.1rem 0}
.risk b{font-size:.75rem;padding:0 .55rem;border-radius:99px;line-height:1.1rem;background:var(--hov);color:var(--muted)}
.risk.low b{background:var(--okbg);color:var(--okfg)}.risk.medium b{background:var(--wbg);color:var(--wfg)}
.risk.high b{background:var(--badbg);color:var(--bad)}
.box{background:var(--bg);border:1px solid var(--line);border-radius:.5rem;padding:.5rem .75rem;margin:.6rem 0;
font-size:.85rem;overflow-wrap:anywhere}
.flash{background:var(--card);border:1px solid var(--line);border-left:.3rem solid var(--accent);
border-radius:.5rem;padding:.5rem .8rem;margin:0 0 .9rem}
.offline{border-left-color:var(--bad)}
.empty{color:var(--muted);text-align:center;padding:1.2rem}
.hist{list-style:none;margin:0;padding:0}
.hist li{border-bottom:1px solid var(--line)}
.hist li:last-child{border-bottom:0}
.hist .hrow{display:flex;align-items:center;gap:.7rem;width:100%;min-height:0;padding:.6rem 1rem;border:0;
border-radius:0;background:none;text-align:left;font-weight:400;font-size:inherit}
.hist .hrow:hover{background:var(--hov)}
.hist .hrow:focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
.hist .what{min-width:0;flex:1}.hist .what b{font-weight:600}
.hist .what small{display:block;font-family:ui-monospace,Menlo,monospace;font-size:.75rem;overflow-wrap:anywhere}
.hist .when{color:var(--muted);font-size:.8rem;white-space:nowrap}
.card.flush{padding:0;overflow:hidden}
.card.flush .more-link{display:block;padding:.6rem 1rem;border-top:1px solid var(--line);font-size:.85rem}
.hfoot{display:flex;flex-wrap:wrap;gap:0 1.25rem;align-items:center;border-top:1px solid var(--line)}
.hfoot .more-link,.card.flush .hfoot .more-link{border-top:0}.hfoot .muted{font-size:.8rem;margin-left:auto;padding-right:1rem}
.hfilters{display:flex;flex-wrap:wrap;gap:.5rem;padding:.7rem 1rem;border-bottom:1px solid var(--line)}
.hfilters input,.hfilters select{font:inherit;min-height:2.25rem;flex:1 1 9rem;padding:.2rem .5rem;
border-radius:.5rem;border:1px solid var(--line);background:var(--card);color:var(--fg)}
.hfilters input{flex-basis:100%}
dialog.dlg{padding:0;border:1px solid var(--line);border-radius:.8rem;background:var(--card);color:var(--fg);
width:min(46rem,calc(100% - 2rem));max-height:calc(100dvh - 3rem);overflow:hidden}
dialog.dlg[open]{display:flex;flex-direction:column}
dialog.dlg::backdrop{background:rgba(0,0,0,.55)}
.dhead{display:flex;align-items:center;gap:.8rem;padding:.7rem 1rem;border-bottom:1px solid var(--line)}
.dhead h2{flex:1;font-size:1rem}
.dbody{overflow:auto;padding:.4rem 1rem calc(1.2rem + env(safe-area-inset-bottom,0px));overscroll-behavior:contain}
.dtitle{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin:.6rem 0 .2rem}
.dtitle b{font-size:1.1rem;overflow-wrap:anywhere}
dl.kv{display:grid;grid-template-columns:9rem minmax(0,1fr);gap:.35rem .9rem;margin:.6rem 0}
dl.kv dt{color:var(--muted);font-size:.8rem;padding-top:.1rem}dl.kv dd{margin:0;overflow-wrap:anywhere}
dl.kv code,.tl code{font-family:ui-monospace,Menlo,monospace;font-size:.82rem}
.tl{list-style:none;margin:0;padding:0;border-left:2px solid var(--line)}
.tl li{padding:.15rem 0 .5rem .8rem;position:relative;overflow-wrap:anywhere}
.tl li::before{content:"";position:absolute;left:-.38rem;top:.55rem;width:.6rem;height:.6rem;border-radius:50%;
background:var(--line)}
.tl time{color:var(--muted);font-size:.78rem;margin-right:.4rem}.tl .ev{display:block;color:var(--muted);
font-size:.78rem;font-family:ui-monospace,Menlo,monospace}
@media (max-width:42rem){
 dialog.dlg{width:100%;max-width:100%;margin:auto 0 0;max-height:92dvh;border-radius:.8rem .8rem 0 0;border-bottom:0}
 dl.kv{grid-template-columns:1fr;gap:.05rem}dl.kv dd{margin-bottom:.45rem}
}
.devices{list-style:none;padding:0;margin:0}.devices li{display:flex;gap:.8rem;align-items:center;
padding:.7rem 1rem;border-top:1px solid var(--line)}
.srow{display:flex;align-items:center;gap:1rem;padding:.75rem 0;border-top:1px solid var(--line)}
.card h2+.srow{border-top:0;margin-top:.2rem}
.t{flex:1;min-width:0}.t b,.t small{display:block}
.chead{display:flex;align-items:center;gap:.8rem;padding:1rem 1rem .2rem}.chead h2{margin:0;flex:1}
.cnote{margin:0;padding:0 1rem .6rem}
.notify{margin:.5rem 0}.notify .btn{margin-right:.5rem}
.tbl{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:.7rem;
overflow:hidden}
.tbl th{text-align:left;font-size:.75rem;color:var(--muted);padding:.55rem .8rem;border-bottom:1px solid var(--line)}
.tbl td{padding:.6rem .8rem;border-bottom:1px solid var(--line);vertical-align:top}
.tbl tr:last-child td{border-bottom:0}
.tbl td button{white-space:nowrap}
.tbl td[data-label=Time],.tbl td[data-label=Outcome],.tbl td[data-label=Risk],.tbl td[data-label=Took]
{white-space:nowrap;overflow-wrap:normal}
@media (max-width:42rem){
 main{padding:.9rem max(.75rem,env(safe-area-inset-right,0px)) calc(2.5rem + env(safe-area-inset-bottom,0px)) max(.75rem,env(safe-area-inset-left,0px))}
 .who{display:none}
 .who+.rl{margin-left:auto}
 .tbl thead{display:none}
 .tbl,.tbl tbody,.tbl tr,.tbl td{display:block;width:100%}
 .tbl tr{border-bottom:1px solid var(--line);padding:.4rem .7rem}
 .tbl td{border:0;padding:.2rem 0;display:flex;gap:.75rem}
 .tbl td::before{content:attr(data-label);flex:0 0 5.5rem;color:var(--muted);font-size:.8rem;padding-top:.1rem}
 .tbl td>*{min-width:0}
}
@media (max-width:19.99rem){.decide-row{flex-direction:column}}
/* the approval settings and the one action (_action_card): radios hidden, setting chips are their labels; per-card
   CSS shows the rows that apply and the one button for the checked settings */
.gcard{margin:.9rem 0 0}
.gcard .gd,.gcard .gk,.gcard .gw,.gcard .gx{position:absolute;opacity:0;width:1px;height:1px;margin:0;pointer-events:none}
.gcard .seg{display:flex;flex-wrap:wrap;align-items:center;gap:.35rem;margin:0 0 .55rem}
.gcard .gcov{display:none}
.gcard .slbl{flex-basis:100%;font-size:.72rem;font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--muted)}
.chip.set{display:inline-flex;align-items:center;justify-content:center;margin:0;min-height:2.75rem;padding:.2rem .8rem;
font-weight:500;font-size:.85rem;border-radius:.5rem;border:1px solid var(--line);background:var(--card);color:var(--fg);
cursor:pointer;white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis;flex:0 1 auto}
.gcard .gdur .chip.set{flex:1 1 0;min-width:2.9rem;padding:.2rem .3rem}
.gcard .gdur .chip.off{flex:1 1 0;min-width:2.9rem;min-height:2.75rem;justify-content:center;padding:.2rem .3rem;border-radius:.5rem;font-weight:500;font-size:.85rem}
.gcard .gwarn,.gcard .gnote{display:none;margin:0 0 .55rem;padding:.45rem .6rem;border-left:.25rem solid var(--warn);
border-radius:.3rem;background:var(--wbg);color:var(--wfg);font-size:.82rem;line-height:1.35}
.ggo{display:flex;gap:.6rem;align-items:flex-start;margin:.7rem 0 .2rem}
.ggo .go{display:none;flex:1 1 auto;min-width:0;min-height:3rem;flex-direction:column;align-items:center;justify-content:center;
gap:.1rem;text-align:center;font-size:.95rem}
.ggo .go1{flex:1 1 auto;min-height:3rem;font-size:1rem}
.ggo .go small{color:inherit;opacity:.9;font-weight:400;font-size:.78rem;overflow-wrap:anywhere}
.ggo .go.loud{background:var(--wfg);border-color:var(--wfg);color:var(--card)}
.ggo .gpick{display:none;flex:1;margin:0;align-self:center;color:var(--muted);font-size:.85rem}
.btn.deny2{flex:0 0 auto;min-height:3rem;padding:.35rem 1rem;font-size:.9rem;background:transparent;border:1px solid var(--danger);
color:var(--danger)}
.btn.deny2:hover{background:var(--badbg)}
.gcard .scope{margin:.3rem 0 0}
"""


# whom a card's standing approval applies to: the form's rule_scope values, as the card says them
WHO_TEXT = {"client": "this client only", "any": "any client"}



_WORKING_JS = (
    "document.getElementById('f').addEventListener('submit',function(){"
    "setTimeout(function(){document.querySelectorAll('button').forEach(function(b){b.disabled=true});"
    "document.getElementById('w').hidden=false},0)});")

_GRANTS_JS = r'''
(function(){
  function fmt(s){return s>=60?'in '+Math.ceil(s/60)+' min':'in under a minute';}
  function tick(){var any=false;document.querySelectorAll('time[data-gexp]').forEach(function(t){
    var s=Math.floor(t.getAttribute('data-gexp')-Date.now()/1000);
    if(s<=0){t.textContent='expired';any=true;return;}t.textContent=fmt(s);});
    if(any)setTimeout(function(){location.reload();},1500);}
  tick();setInterval(tick,1000);
})();
'''

_CE_LOCK = threading.Lock()
_CE_LIMIT = 120          # client events per user per minute


def _ce_str(v, n):
    if not isinstance(v, str):
        return None
    return "".join(ch if ch.isprintable() else " " for ch in v)[:n]


def _ce_int(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        return max(-1, min(int(v), 10**9))
    except (ValueError, OverflowError):
        return None


def _ce_path(v):
    """A URL reduced to its pathname: no scheme, host, query or fragment."""
    if not isinstance(v, str):
        return None
    try:
        p = urllib.parse.urlsplit(v[:300]).path
    except ValueError:
        return None
    return _ce_str(p, 80) or "/"


def sanitize_client_event(obj):
    """Allowlisted, length-capped copy of a browser-reported event, or None."""
    if not isinstance(obj, dict):
        return None
    out = {}
    for key, n in (("kind", 40), ("v", 8), ("tag", 40), ("action", 40), ("err", 120),
                   ("state", 24), ("note", 80)):
        if key in obj:
            val = _ce_str(obj[key], n)
            if val is not None:
                out[key] = val
    for key in ("clients", "ms", "queued", "seen"):
        if key in obj:
            val = _ce_int(obj[key])
            if val is not None:
                out[key] = val
    for key in ("ok", "visible", "persist"):
        if isinstance(obj.get(key), bool):
            out[key] = obj[key]
    if isinstance(obj.get("client_paths"), list):
        out["client_paths"] = [p for p in (_ce_path(x) for x in obj["client_paths"][:5])
                               if p is not None]
    if "kind" not in out:
        return None
    return out


# Open/closed state of the collapsible parts of a card ("Request details", "Script contents").
# The card markup is replaced when its version changes (for example when the risk assessment
# arrives); the keys below (request id, kind, position) let the poll put open ones back.
_KEEP_JS = proposals_mod.JS + rulesprop_mod.JS + r'''
function asbDetailKeys(root,fn){root.querySelectorAll('article[data-id]').forEach(function(a){
  a.querySelectorAll('details.reqdetails,details.asent,details.scripts,details.gentry').forEach(function(d,i){
    fn(d,a.getAttribute('data-id')+'|'+d.className+'|'+i);});});}
function asbOpenKeys(root){var o=[];asbDetailKeys(root,function(d,k){if(d.open)o.push(k);});return o;}
function asbReopen(root,keys){asbDetailKeys(root,function(d,k){if(keys.indexOf(k)>=0)d.open=true;});}
'''

# Signed-out handling, on every page that has the header. The site sits behind single sign-on: once the
# SSO session expires the proxy answers background requests with a redirect to the login page (or a
# 401/403, or the login HTML), which a script cannot tell from "the network is down" unless it asks
# for redirect:'manual'. window.asbAuth is the shared state: pollers and heartbeats ask expired(r),
# call mark() on a signed-out answer, and stop while out is true. A reload starts over.
_SESSION_JS = r'''
(function(){
  var cfg=window.ASB_PAGE||{}, LONG=300000, GAP=60000, hiddenAt=null, subs=[],
      bar=document.getElementById('signedout'), btn=document.getElementById('so-btn'),
      rl=document.getElementById('asb-reload'), A=window.asbAuth={out:false};
  A.on=function(f){subs.push(f);};
  A.standalone=function(){try{return navigator.standalone===true||
    !!(window.matchMedia&&window.matchMedia('(display-mode: standalone)').matches);}catch(e){return false;}};
  // html: an HTML body is what this request normally returns (a fragment), so only the status counts
  A.expired=function(r,html){
    if(!r)return false;
    if(r.type==='opaqueredirect'||r.redirected||r.status===0||r.status===401||r.status===403)return true;
    if(!html&&r.status>=200&&r.status<300&&r.status!==204){
      var ct='';try{ct=r.headers.get('content-type')||'';}catch(e){}
      if(ct.indexOf('text/html')>=0)return true;}
    return false;};
  A.mark=function(){
    if(A.out)return;A.out=true;
    if(bar)bar.hidden=false;
    if(btn){try{btn.focus();}catch(e){}}
    subs.forEach(function(f){try{f();}catch(e){}});};
  // true when a menu, confirm step or dialog is open: never reload under the user's hands
  A.busy=function(){try{return !!document.querySelector('dialog[open], details[open]');}catch(e){return true;}};
  A.probe=function(){
    return fetch('/?fragment=1',{credentials:'same-origin',cache:'no-store',redirect:'manual'}).then(function(r){
      if(A.expired(r,true))return true;
      if(!r.ok)return false;
      return r.text().then(function(t){return t.indexOf('id=cards')<0;});},function(){return false;});};
  function reload(){if(cfg.get===false)location.assign('/');else location.reload();}
  // automatic reload: at most one per minute per tab, remembered across the reload itself
  function auto(){
    var now=Date.now(),last=0;
    try{last=+sessionStorage.getItem('asb_auto_reload')||0;}catch(e){return false;}
    if(now-last<GAP)return false;
    try{sessionStorage.setItem('asb_auto_reload',String(now));}catch(e){return false;}
    reload();return true;}
  A.auto=auto;
  // The user asked to see the page now (tapped a notification): sign in again at once, no one-a-minute limit
  A.reload=reload;
  if(btn)btn.addEventListener('click',function(){location.assign('/');});
  if(rl){if(A.standalone())rl.hidden=false;rl.addEventListener('click',reload);}
  document.addEventListener('visibilitychange',function(){
    if(document.hidden){hiddenAt=Date.now();return;}
    var gap=hiddenAt?Date.now()-hiddenAt:0;hiddenAt=null;
    // already signed out (the polls stopped): coming back to the tab starts the sign-in, whatever the absence
    if(A.out){if(cfg.get!==false&&!A.busy())auto();return;}
    if(gap<LONG)return;
    A.probe().then(function(bad){
      if(!bad)return;
      if(cfg.get!==false&&!A.busy()&&auto())return;
      A.mark();});});
})();
'''

# Presence heartbeat: POST /presence while this tab is visible (and focused, when the broker
# is configured with require_focus). The config object is prepended by _page(). A visible beat
# also lists the pending request cards on the page (`shown`): the page's display ack, without
# which presence holds no notification for more than `ack_s`. The dashboard calls
# window.asbPresenceNow() when its cards change, so a new card is acked within one card poll.
_PRESENCE_JS = r'''
(function(){
  var cfg=window.ASB_PRESENCE||{}, every=cfg.every||10000, dead=false, was=false, timer=null, A=window.asbAuth||{},
      tab=(Math.random().toString(36).slice(2,10)+Date.now().toString(36)).slice(0,24);
  function vis(){try{return document.visibilityState==='visible'&&(!cfg.focus||document.hasFocus());}
    catch(e){return false;}}
  function shown(){var o=[];try{var l=document.querySelectorAll('article.req[data-id]');
    for(var i=0;i<l.length&&o.length<20;i++)o.push(l[i].getAttribute('data-id'));}catch(e){}return o;}
  function beat(v){if(dead||A.out)return;try{
    var b={v:v,tab:tab};if(v){var s=shown();if(s.length)b.shown=s;}
    fetch('/presence',{method:'POST',credentials:'same-origin',keepalive:true,redirect:'manual',
      headers:{'Content-Type':'application/json','X-Requested-With':'asb'},
      body:JSON.stringify(b)}).then(function(r){
        if(A.expired&&A.expired(r))A.mark();
        else if(r&&r.status===404)dead=true;}).catch(function(){});}catch(x){}}
  function sync(){var v=vis();if(v){beat(true);was=true;}else if(was){beat(false);was=false;}}
  function tick(){if(vis()){beat(true);was=true;}}
  document.addEventListener('visibilitychange',sync);
  window.addEventListener('focus',sync);window.addEventListener('blur',sync);
  window.addEventListener('pagehide',function(){if(was){beat(false);was=false;}});
  window.asbPresenceNow=tick;
  sync();timer=setInterval(function(){if(dead)clearInterval(timer);else tick();},every);
})();
'''

_DASH_JS = r'''
(function(){
  var lastRep={}, A=window.asbAuth||{out:false,expired:function(){return false;},mark:function(){},on:function(){}};
  function report(kind,extra,gap){try{
    if(A.out)return;
    var now=Date.now();if(gap&&lastRep[kind]&&now-lastRep[kind]<gap)return;lastRep[kind]=now;
    var b=extra||{};b.kind=kind;
    fetch('/push/event',{method:'POST',credentials:'same-origin',keepalive:true,redirect:'manual',
      headers:{'Content-Type':'application/json','X-Requested-With':'asb'},
      body:JSON.stringify(b)}).then(function(r){if(A.expired(r))A.mark();}).catch(function(){});}catch(x){}}
  A.on(function(){if(off)off.hidden=true;});
  report('page_load',{note:location.pathname,state:document.visibilityState});
  var cards=document.getElementById('cards'), flash=document.getElementById('flash'),
      off=document.getElementById('offline'), recent=document.getElementById('recent'),
      last=cards?cards.getAttribute('data-version'):null,
      hl=document.getElementById('hlist'), hform=document.getElementById('hform'),
      hs={all:hl?hl.getAttribute('data-all')==='1':false,limit:hl?+hl.getAttribute('data-limit'):0},
      hseq=0, hmore=25;
  function secs(){document.querySelectorAll('time[data-exp]').forEach(function(t){
    var s=Math.max(0,Math.floor(t.getAttribute('data-exp')-Date.now()/1000));
    t.textContent='expires in '+s+'s';});}
  function title(){if(!cards)return;var n=cards.querySelectorAll('article').length;
    document.title=(n?'('+n+') ':'')+'Agent Secret Broker';}
  function parse(h){return new DOMParser().parseFromString(h,'text/html');}
  // The Requests tab count lives in the page chrome, outside the polled fragment, so the
  // poll carries it (data-attention) and updates it here, on every poll, whether or not the cards changed.
  function badge(n){var a=document.querySelector('nav.tabs a[href="/"]');if(!a)return;
    var c=a.querySelector('.count');n=parseInt(n,10)||0;
    if(!n){if(c)c.remove();return;}
    if(!c){c=document.createElement('span');c.className='count';a.appendChild(document.createTextNode(' '));a.appendChild(c);}
    c.textContent=String(n);}
  var nbtn=document.getElementById('notify'), nmsg=document.getElementById('notify-state'),
      seen={};
  function ids(root){var o={};root.querySelectorAll('article[data-id]').forEach(function(a){
    o[a.getAttribute('data-id')]=a.querySelector('h2')?a.querySelector('h2').textContent:'';});return o;}
  function want(){try{return localStorage.getItem('notify')==='1';}catch(e){return false;}}
  function remember(v){try{localStorage.setItem('notify',v?'1':'0');}catch(e){}}
  function nshow(){
    if(!nbtn)return;
    var tbtn=document.getElementById('notify-test');
    if(!('Notification' in window)){nbtn.hidden=true;
      nmsg.textContent='This browser cannot show notifications.';return;}
    var p=Notification.permission;
    if(p==='denied'){nbtn.hidden=true;
      nmsg.textContent='Notifications are blocked for this site in the browser settings.';return;}
    var on=p==='granted'&&want();
    nbtn.hidden=false;
    if(tbtn)tbtn.hidden=!on;
    nbtn.textContent=on?'Turn off notifications on this device':'Notify me on this device';
    nmsg.textContent=on?'You will get a notification when a request arrives, as long as this page '
      +'stays open in a tab or window.':'Notifications only arrive while this page is open.';}
  function why(t){var e=document.getElementById('notify-why');if(e)e.textContent=t;}
  function fire(title,body,tag){
    // not on Chrome/Edge for macOS: see PERSIST in the service worker
    var ua=navigator.userAgent||'',persist=!(/Macintosh/.test(ua)&&/Chrome\//.test(ua));
    try{var n=new Notification(title,{body:body,tag:tag,requireInteraction:persist});
      n.onclick=function(){try{window.focus();}catch(x){}poll();n.close();};return true;}
    catch(e){why('The browser refused to show a notification ('+e.name+'). '
      +'Some mobile browsers need an installed web app for this.');return false;}}
  function announce(found){
    var fresh=Object.keys(found).filter(function(id){return seen[id]===undefined;});
    if(!fresh.length||pushOn)return;
    if(!('Notification' in window)||Notification.permission!=='granted'||!want()){
      why('A request arrived but notifications are off on this device.');return;}
    if(!document.hidden&&document.hasFocus()){
      why('A request arrived while this page was in front, so no pop-up was shown.');return;}
    fresh.forEach(function(id){fire('Approval needed',found[id]||'A secret was requested',id);});
    why('Last request: notification sent to the browser ('+new Date().toLocaleTimeString()+'). '
      +'If nothing appeared, check the operating system notification settings for this browser.');}
  function track(found){announce(found);seen=found;}
  var tbtn=document.getElementById('notify-test');
  if(tbtn)tbtn.addEventListener('click',function(){
    if(!('Notification' in window)||Notification.permission!=='granted'){
      why('Notifications are not allowed for this site yet.');return;}
    if(fire('Test notification','If you can see this, notifications work on this device.','test'))
      why('Test sent ('+new Date().toLocaleTimeString()+'). If nothing appeared, the browser or '
        +'operating system is hiding it.');});
  if(nbtn)nbtn.addEventListener('click',function(){
    if(!('Notification' in window))return;
    if(Notification.permission==='granted'&&want()){remember(false);nshow();return;}
    var go=function(p){if(p==='granted')remember(true);nshow();};
    var r=Notification.requestPermission(go);if(r&&r.then)r.then(go);});
  var pbtn=document.getElementById('push-enable'), pst=document.getElementById('push-state'),
      pushOn=false;
  function u8(b){var s=(b+'='.repeat((4-b.length%4)%4)).replace(/-/g,'+').replace(/_/g,'/'),
    r=atob(s),o=new Uint8Array(r.length);for(var i=0;i<r.length;i++)o[i]=r.charCodeAt(i);return o;}
  function pshow(){
    if(!('serviceWorker' in navigator)||!('PushManager' in window)){
      if(pbtn){pbtn.hidden=true;pst.textContent='This browser cannot receive push notifications.';}return;}
    navigator.serviceWorker.getRegistration('/').then(function(reg){
      return reg?reg.pushManager.getSubscription():null;}).then(function(sub){
      pushOn=!!sub;if(!pbtn)return;pbtn.hidden=false;
      pbtn.textContent=sub?'Register this device again':'Enable on this device';
      pst.textContent=sub?'This device has a subscription. It receives notifications with the '
        +'browser closed, as long as the browser is allowed to run in the background.':
        'Not enabled on this device.';});}
  if(pbtn)pbtn.addEventListener('click',function(){
    pst.textContent='Working...';
    Notification.requestPermission().then(function(p){
      if(p!=='granted')throw new Error('notifications are not allowed for this site');
      return navigator.serviceWorker.register('/sw.js',{scope:'/'}).then(function(r){
        report('sw_registered',{ok:true});return r;},function(e){
        report('sw_register_failed',{ok:false,err:String(e&&e.message||e)});throw e;});})
    .then(function(){return navigator.serviceWorker.ready;})
    .then(function(reg){return reg.pushManager.getSubscription().then(function(sub){
      return sub||reg.pushManager.subscribe({userVisibleOnly:true,
        applicationServerKey:u8(pbtn.getAttribute('data-key'))});});})
    .then(function(sub){var j=sub.toJSON();
      return fetch('/push/subscribe',{method:'POST',credentials:'same-origin',
        body:new URLSearchParams({csrf:pbtn.getAttribute('data-csrf'),endpoint:j.endpoint,
          p256dh:j.keys.p256dh,auth:j.keys.auth})});})
    .then(function(r){if(!r.ok)throw new Error('the broker refused the subscription');
      location.reload();})
    .catch(function(e){pst.textContent='Could not enable: '+(e&&e.message||e);});});
  // Service worker status block (Settings only): what the browser runs vs what the server serves
  var swbox=document.getElementById('sw-box');
  function swt(id,t){var e=document.getElementById(id);if(e)e.textContent=t;}
  function swv(v){return v?'v'+v:'none';}
  // Ask a worker for its version; resolves null (no worker), a string, or undefined (no reply in 2 s)
  function swask(w,id){return new Promise(function(res){
    if(!w){res(null);return;}
    var done=false,t=setTimeout(function(){fin(undefined);},2000);
    function fin(v){if(done)return;done=true;clearTimeout(t);
      navigator.serviceWorker.removeEventListener('message',on);res(v);}
    function on(m){var d=m.data;if(d&&d.type==='version'&&d.id===id)fin(String(d.v));}
    navigator.serviceWorker.addEventListener('message',on);
    try{w.postMessage({type:'version',id:id});}catch(x){fin(undefined);}});}
  // Chrome only re-fetches /sw.js on its own at navigations (and at most daily on push);
  // an update that fails (e.g. SSO redirect on the script fetch) leaves the old worker
  // running silently. So every page load asks explicitly and records the outcome.
  var swupdres='not run';
  function swautoupdate(){
    if(!('serviceWorker' in navigator))return;
    navigator.serviceWorker.getRegistration('/').then(function(reg){
      if(!reg){swupdres='no registration';return;}
      return reg.update().then(function(){swupdres='ok at '+new Date().toLocaleTimeString()
        +(reg.installing||reg.waiting?' (newer worker found)':' (no change)');
        report('sw_update_check',{ok:true,note:reg.installing||reg.waiting?'newer':'same'});
        swt('sw-upd',swupdres);},function(e){
        swupdres='FAILED: '+String(e&&e.message||e).slice(0,80);
        report('sw_update_check',{ok:false,err:String(e&&e.message||e).slice(0,100)});
        swt('sw-upd',swupdres);});
    }).catch(function(){});}
  // The worker keeps its last 10 steps locally; ask it and show them (kinds and outcomes only).
  function swlog(w){
    if(!w){swt('sw-log','none');return;}
    var t=setTimeout(function(){fin(null);},2000),done=false;
    function fin(rows){if(done)return;done=true;clearTimeout(t);
      navigator.serviceWorker.removeEventListener('message',on);
      swt('sw-log',rows===null?'worker did not answer (older than v11)':!rows.length?'nothing recorded yet':
        rows.map(function(r){return new Date(r.t).toLocaleTimeString()+' '+r.k
          +(r.ok===false?' FAIL':'')+(r.n?' ('+r.n+')':'');}).join('; '));}
    function on(m){var d=m.data;if(d&&d.type==='diaglog'&&d.id==='sw-log')fin(d.rows||[]);}
    navigator.serviceWorker.addEventListener('message',on);
    try{w.postMessage({type:'diag',id:'sw-log'});}catch(x){fin(null);}}
  function swpath(u){try{return new URL(u).pathname;}catch(x){return String(u||'');}}
  function swstatus(cls,text,note){var s=document.getElementById('sw-status');
    if(s){s.className='pill '+cls;s.textContent=text;}swt('sw-note',note||'');}
  function swcheck(){
    if(!swbox)return Promise.resolve();
    var exp=swbox.getAttribute('data-expected'),upd=document.getElementById('sw-update');
    swt('sw-expected',swv(exp));
    swstatus('plain','Checking','');
    if(upd)upd.hidden=true;
    if(!('serviceWorker' in navigator)){swstatus('bad','Unsupported',
      'This browser has no service workers.');return Promise.resolve();}
    swt('sw-controlled',navigator.serviceWorker.controller?'yes':'no');
    var cs=document.getElementById('sw-clear');
    if(window.caches&&caches.keys)caches.keys().then(function(n){
      swt('sw-caches',n.length?n.length+': '+n.join(', '):'No caches');if(cs)cs.hidden=!n.length;
      cs&&(cs.onclick=function(){Promise.all(n.map(function(k){return caches.delete(k);}))
        .then(swcheck);});},function(){swt('sw-caches','No caches');});
    else swt('sw-caches','No caches');
    // the server may have moved on since this page loaded: ask /sw.js itself
    var live=fetch('/sw.js',{credentials:'same-origin',cache:'no-store',redirect:'manual'}).then(function(r){
      return r.headers.get('X-SW-Version')||exp;},function(){return exp;});
    return live.then(function(e2){exp=e2;swt('sw-expected',swv(exp));
      return navigator.serviceWorker.getRegistration('/');}).then(function(reg){
      if(!reg){swt('sw-running','none');swt('sw-waiting','none');swt('sw-reg','none');
        swt('sw-sub','absent');
        swstatus('bad','No worker registered','Use "Enable on this device" above to register it.');
        report('sw_status',{state:'none',note:'expected '+swv(exp)});return;}
      var wk=reg.waiting||reg.installing;
      swt('sw-reg',reg.scope?swpath(reg.scope)+', '+(reg.active?reg.active.state:wk?wk.state:'none')
        +', '+swpath((reg.active||wk||{}).scriptURL):'none');
      swt('sw-upd',swupdres);swlog(reg.active);
      reg.pushManager.getSubscription().then(function(sub){
        swt('sw-sub',sub?'present':'absent');},function(){swt('sw-sub','absent');});
      return Promise.all([swask(reg.active,'active'),swask(wk,'waiting')]).then(function(r){
        var run=r[0],wv=r[1],state;
        swt('sw-running',run===null?'none':run===undefined?'not responding':swv(run));
        swt('sw-waiting',wk?(wv===undefined?'not responding':swv(wv))+' ('+wk.state+')':'none');
        var note=wk?'A newer worker is waiting; the old one keeps control until all tabs '
          +'close or you update it here.':'';
        if(run&&run===exp){state='current';swstatus('ok','Up to date',note);}
        else if(run){state='stale';swstatus('warn','Stale: running v'+run+', server has v'+exp,note);}
        else if(run===undefined){state='noreply';swstatus('warn','Stale: running worker did not answer, '
          +'server has v'+exp,'Workers older than v6 cannot answer this check.'+(note?' '+note:''));}
        else{state='none';swstatus('bad','No active worker',note);}
        if(upd)upd.hidden=state==='current'&&!wk;
        report('sw_status',{v:run||undefined,state:state,note:'expected '+swv(exp)});});
    }).catch(function(e){swstatus('bad','Check failed',String(e&&e.message||e));});}
  function swupdate(){
    var upd=document.getElementById('sw-update');if(upd)upd.disabled=true;
    swstatus('plain','Updating','');
    var done=false;
    navigator.serviceWorker.addEventListener('controllerchange',function(){
      if(done)return;done=true;location.reload();});
    navigator.serviceWorker.getRegistration('/').then(function(reg){
      if(!reg)throw new Error('no registration');
      function skip(){if(reg.waiting)reg.waiting.postMessage({type:'skip'});}
      reg.addEventListener('updatefound',function(){var w=reg.installing;
        if(w)w.addEventListener('statechange',function(){if(w.state==='installed')skip();});});
      return reg.update().then(skip);})
    .then(function(){setTimeout(function(){if(done)return;if(upd)upd.disabled=false;
      swcheck();},8000);})
    .catch(function(e){if(upd)upd.disabled=false;swstatus('bad','Update failed',String(e&&e.message||e));});}
  if(swbox){
    var sr=document.getElementById('sw-recheck'),su=document.getElementById('sw-update');
    if(sr)sr.addEventListener('click',swcheck);
    if(su)su.addEventListener('click',swupdate);
    swcheck();}
  // History list: one component, one query. hq() is the state (view, filters, how
  // many rows) as a query string; polls and filter changes fetch the same fragment.
  function hq(){
    var p=new URLSearchParams();
    if(hs.all){p.set('view','all');
      ['q','outcome','secret','mode'].forEach(function(k){
        var el=hform&&hform.elements[k];if(el&&el.value)p.set(k,el.value);});
      var ua=hform&&hform.elements['unasked'];if(ua&&ua.checked)p.set('unasked','1');
      if(hs.limit>hmore)p.set('limit',hs.limit);}
    return p.toString();}
  function poll(){
    if(!cards||A.out)return Promise.resolve();
    var seq=hseq,q=hq();
    // redirect:'manual': an SSO login redirect must not look like a network error
    return fetch('/?fragment=1'+(q?'&'+q:''),{credentials:'same-origin',cache:'no-store',redirect:'manual'})
      .then(function(r){if(A.expired(r,true)){A.mark();return null;}if(!r.ok)throw 0;return r.text();})
      .then(function(h){if(h===null)return;
        var d=parse(h),c=d.getElementById('cards'),nl=d.getElementById('hlist');
        if(!c){A.mark();return;}
        if(window.asbLT)window.asbLT(d);      // local times first, so the comparison below sees like with like      // a 200 without the cards is the login page
        badge(c.getAttribute('data-attention'));
        if(c.getAttribute('data-version')!==last){
          last=c.getAttribute('data-version');var wasopen=asbOpenKeys(cards),wasck=asbChecked(cards);
          cards.innerHTML=c.innerHTML;asbReopen(cards,wasopen);asbRecheck(cards,wasck);asbGSync(cards);bind();
          track(ids(c));
          if(window.asbPresenceNow)window.asbPresenceNow();}   // the display ack for a new card
        if(hl&&nl&&seq===hseq&&nl.innerHTML!==hl.innerHTML)hl.innerHTML=nl.innerHTML;
        refreshdetail();
        off.hidden=true;secs();title();})
      .catch(function(){if(!A.out)off.hidden=false;});}
  function hload(){
    hseq++;if(hform)hform.hidden=!hs.all;
    try{var q=hq();history.replaceState(null,'',q?'/?'+q:'/');}catch(x){}
    return poll();}
  var htimer=null;
  if(hform){
    hform.addEventListener('submit',function(e){e.preventDefault();hs.limit=hmore;hload();});
    hform.addEventListener('change',function(){hs.limit=hmore;hload();});
    hform.addEventListener('input',function(e){if(e.target.name!=='q')return;
      clearTimeout(htimer);htimer=setTimeout(function(){hs.limit=hmore;hload();},300);});}
  // Detail pop-over: the server renders (and escapes) the fragment; it is the
  // only thing put into the dialog, and the dialog sits outside the polled areas.
  var dlg=document.getElementById('hdlg'), dbody=document.getElementById('hbody'),
      dseq=0, dfor=null, dopener=null, dtxt=null;
  function opendetail(btn){
    var id=btn.getAttribute('data-id');
    if(!dlg||!dlg.showModal){location.href='/request/'+encodeURIComponent(id);return;}
    var n=++dseq;dfor=id;dopener=btn;
    dbody.textContent='Loading...';
    if(!dlg.open)dlg.showModal();
    fetch('/request/'+encodeURIComponent(id)+'?fragment=1',{credentials:'same-origin',cache:'no-store',redirect:'manual'})
      .then(function(r){if(A.expired(r,true)){A.mark();return {s:-1,t:''};}
        return r.text().then(function(t){return {s:r.status,t:t};});})
      .then(function(o){if(n!==dseq)return;
        if(o.s===-1)dbody.textContent='Your session expired. Close this and sign in again.';
        else if(o.s===200){dbody.innerHTML=o.t;dtxt=o.t;}
        else dbody.textContent=o.s===409?'This request is still waiting; decide it from its card.'
          :'This request is not in the history.';})
      .catch(function(){if(n===dseq)dbody.textContent='Could not load the details.';});}
  // a description or rating that arrives while the pop-over is open replaces its text in place
  function refreshdetail(){
    if(!dlg||!dlg.open||!dfor||dtxt===null)return;
    var n=dseq,id=dfor;
    fetch('/request/'+encodeURIComponent(id)+'?fragment=1',{credentials:'same-origin',cache:'no-store',redirect:'manual'})
      .then(function(r){return r.status===200?r.text():null;})
      .then(function(t){if(t===null||n!==dseq||id!==dfor||t===dtxt)return;dbody.innerHTML=t;dtxt=t;})
      .catch(function(){});}
  if(dlg){
    dlg.addEventListener('click',function(e){if(e.target===dlg)dlg.close();});
    var dc=document.getElementById('hclose');if(dc)dc.addEventListener('click',function(){dlg.close();});
    dlg.addEventListener('close',function(){dseq++;
      // the list may have been redrawn while open: find the row again by id
      var b=recent&&dfor?recent.querySelector('button.hrow[data-id="'+dfor+'"]'):null;
      var t=b||dopener;if(t&&t.isConnected)t.focus();dfor=dopener=null;});}
  if(recent)recent.addEventListener('click',function(e){
    var a=e.target.closest('[data-hact]');
    if(a){e.preventDefault();var k=a.getAttribute('data-hact');
      if(k==='all'){hs.all=true;hs.limit=hmore;}
      else if(k==='less'){hs.all=false;hs.limit=0;}
      else if(k==='more'){hs.limit+=hmore;}
      hload();return;}
    var b=e.target.closest('button.hrow');if(b)opendetail(b);});
  function bind(){document.querySelectorAll('form.decide').forEach(function(f){
    if(f.getAttribute('data-bound'))return;f.setAttribute('data-bound','1');
    f.addEventListener('submit',function(e){
      if(!window.fetch||!e.submitter)return;e.preventDefault();
      var body=new URLSearchParams(new FormData(f));
      body.append(e.submitter.name,e.submitter.value);
      f.querySelectorAll('button').forEach(function(b){b.disabled=true;});
      // follows redirects (the broker answers with its own 303); an SSO redirect then fails as a network
      // error, and the poll in the catch below tells "offline" from "signed out"
      fetch(f.action,{method:'POST',body:body,credentials:'same-origin'})
        .then(function(r){return r.text();})
        .then(function(h){var n=parse(h).getElementById('flash');
          if(n){flash.textContent=n.textContent;flash.hidden=!n.textContent;}
          last=null;return poll();})
        .catch(function(){last=null;poll();});});});}
  seen=cards?ids(cards):{};nshow();pshow();swautoupdate();
  bind();secs();title();if(cards){setInterval(secs,1000);setInterval(poll,3000);}
  document.addEventListener('visibilitychange',function(){
    report('visibility',{visible:!document.hidden,state:document.visibilityState},5000);
    if(!document.hidden)poll();});
  if('serviceWorker' in navigator)navigator.serviceWorker.addEventListener('message',function(m){
    if(m.data&&m.data.type&&m.data.type!=='version'&&m.data.type!=='diaglog')report('sw_message',{note:String(m.data.type),v:String(m.data.v||'')},2000);
    if(m.data&&m.data.type==='poll'){report('poll_requested',{},2000);
      // A notification tap means "show me this request". A tab whose SSO session ended (or ends now, as
      // this poll finds out) signs in again at once instead of showing a banner.
      Promise.resolve(poll()).then(function(){if(A.out&&A.reload)A.reload();});}
    if(m.data&&m.data.type==='diag')why('Service worker v'+m.data.v+': '+m.data.what+' at '
      +new Date().toLocaleTimeString()+'.');});
})();
'''
_DASH_JS = _KEEP_JS + _DASH_JS + proposals_mod.JS_INIT + rulesprop_mod.JS_INIT

# Single source of truth for the worker version: rendered into the worker, the
# X-SW-Version header on /sw.js, and the Settings page ("expected" version).
SW_VERSION = "18"

_SERVICE_WORKER = r"""
var SW_VERSION='__SW_VERSION__';
var Q=[],T0={};
// Chrome (and Edge) on macOS hand requireInteraction notifications to a separate
// "alerts" helper process; clicks on those never reached this worker, and Chrome
// did not count them as shown (it added its own "updated in the background"
// notice). Plain notifications go through Chrome itself and click normally, so
// there we skip requireInteraction; the macOS alert style decides how long they stay.
var UA=String((self.navigator&&self.navigator.userAgent)||'');
var PERSIST=!(/Macintosh/.test(UA)&&/Chrome\//.test(UA));
function HOME_URL(){try{return self.location.origin+'/';}catch(x){return '/';}}
function tell(m){return self.clients.matchAll({type:'window',includeUncontrolled:true}).then(function(cs){
  cs.forEach(function(c){try{c.postMessage(m);}catch(x){}});return cs;});}
// Local diagnostic ring (IndexedDB, last 10 steps: kind, ok, short note/error,
// never request text) so the Settings page can show what this browser did
// without server access. Never rejects.
function dlog(b){
  try{
    if(typeof indexedDB==='undefined')return Promise.resolve();
    return new Promise(function(res){
      try{
        var rq=indexedDB.open('asb-diag',1);
        rq.onupgradeneeded=function(){try{rq.result.createObjectStore('l',{autoIncrement:true});}catch(x){}};
        rq.onerror=function(){res();};rq.onblocked=function(){res();};
        rq.onsuccess=function(){try{
          var db=rq.result,tx=db.transaction('l','readwrite'),st=tx.objectStore('l');
          st.add({t:Date.now(),k:String(b.kind||''),ok:b.ok,
            n:(String(b.note||b.err||b.state||'')+(b.seen!=null?' seen='+b.seen:'')+(b.clients!=null?' win='+b.clients:'')).slice(0,60)});
          var i=0,cu=st.openCursor(null,'prev');
          cu.onsuccess=function(){var c=cu.result;if(!c)return;i++;if(i>10)c.delete();c.continue();};
          tx.oncomplete=tx.onerror=tx.onabort=function(){try{db.close();}catch(x){}res();};
        }catch(x){res();}};
      }catch(x){res();}});
  }catch(e){return Promise.resolve();}
}
function dread(){
  try{
    if(typeof indexedDB==='undefined')return Promise.resolve([]);
    return new Promise(function(res){
      try{
        var rq=indexedDB.open('asb-diag',1),out=[];
        rq.onupgradeneeded=function(){try{rq.result.createObjectStore('l',{autoIncrement:true});}catch(x){}};
        rq.onerror=function(){res(out);};rq.onblocked=function(){res(out);};
        rq.onsuccess=function(){try{
          var db=rq.result,tx=db.transaction('l','readonly'),cu=tx.objectStore('l').openCursor();
          cu.onsuccess=function(){var c=cu.result;if(c){out.push(c.value);c.continue();}};
          tx.oncomplete=tx.onerror=tx.onabort=function(){try{db.close();}catch(x){}res(out.slice(-10));};
        }catch(x){res(out);}};
      }catch(x){res([]);}});
  }catch(e){return Promise.resolve([]);}
}
// Report a step to the broker audit log. Never throws and never rejects; a
// failed beacon (expired SSO session, network) is queued and retried next time.
function rep(kind,x){
  try{
    var b=x||{};b.kind=kind;b.v=SW_VERSION;
    var batch=Q.splice(0,Q.length);
    if(batch.length)b.queued=batch.length;
    batch.push(b);
    return Promise.all([dlog(b)].concat(batch.map(function(o){
      return fetch('/push/event',{method:'POST',credentials:'same-origin',keepalive:true,
        redirect:'manual',headers:{'Content-Type':'application/json','X-Requested-With':'asb'},
        body:JSON.stringify(o)}).then(function(r){
        if(r.status!==204&&r.status!==200)throw new Error('http '+r.status);
      }).catch(function(){if(Q.length<20)Q.push(o);});
    }))).catch(function(){});
  }catch(e){return Promise.resolve();}
}
// Push receipt: the push's own receipt code goes back to the broker (POST /push/receipt), so it knows this
// device got the push. The code is the credential, and it is sent without cookies: it arrives only when the
// sign-in proxy lets this one path through, and only then does the broker watch this device's pushes.
// One try; never throws or rejects.
function receipt(d,k){
  try{
    if(!d||typeof d.receipt!=='string'||!d.receipt)return Promise.resolve();
    return fetch('/push/receipt',{method:'POST',credentials:'omit',keepalive:true,redirect:'manual',
      headers:{'Content-Type':'application/json','X-Requested-With':'asb'},
      body:JSON.stringify({r:d.receipt.slice(0,64),k:k})}).then(function(){},function(){});
  }catch(e){return Promise.resolve();}
}
function em(e){return String(e&&(e.name||'')+(e&&e.message?': '+e.message:'')||e).slice(0,120);}
self.addEventListener('install',function(e){
  e.waitUntil(rep('sw_install').then(function(){return self.skipWaiting();}));});
self.addEventListener('activate',function(e){
  e.waitUntil(self.clients.claim().then(function(){return rep('sw_activate');},
    function(){return rep('sw_activate',{ok:false});}));});
// Chromium (Chrome, Edge, Android): after a push event settles it checks that a
// notification is still on display; one shown and closed inside the event counts
// as nothing shown and Chrome adds its own "updated in the background" banner.
// iOS/Safari workers carry no "Chrome/" in their UA and keep show-then-close.
var CHROMIUM=/Chrome\/|Edg\//.test(UA);
// Last resort so a push never settles with nothing on display.
function minimalShow(tag,title){
  return self.registration.showNotification(title||'Approval needed',{
    body:title?'':'A secret was requested',tag:tag,data:{url:'/'}}).then(function(){return true;},
    function(){return false;});
}
// NEVER read the displayed list (getNotifications) right after showNotification on Chromium.
// Measured on real Chrome 156 / macOS 27 (tools/e2e_push): a getNotifications() issued within a few
// seconds of showNotification() returns nothing for the notification just shown AND makes Chrome drop
// it, so a later click is delivered to Chrome but never reaches this worker (no notificationclick,
// so no tab opens). The same call a few seconds later is harmless. So reads happen BEFORE a show,
// never after it and never alongside it.
// Chromium leaves the brief "Approved: x" notice up (it replaces the approval
// notification under the same tag); sweep earlier notices out BEFORE showing the next one.
// Chromium enforces userVisibleOnly when the push event settles: it checks whether a notification
// is on display and, if not, adds its own "This site has been updated in the background". On
// macOS's native path a notification that showNotification() just resolved is not always
// registered as displayed yet, so the event is held open for a moment after the show. The hold is a
// plain timer: it must not touch notifications (see above) and must be inside waitUntil.
var HOLD_MS=1500;
function hold(){return CHROMIUM?new Promise(function(res){setTimeout(res,HOLD_MS);}):Promise.resolve();}
function sweepResolved(except){
  return self.registration.getNotifications().then(function(ns){
    ns.forEach(function(n){try{if(n.data&&n.data.resolved&&n.tag!==except)n.close();}catch(x){}});
  },function(){}).catch(function(){});
}
// A settled request: replace the notification under its tag with a brief,
// silent, button-less one. Every push must show something (userVisibleOnly; iOS
// revokes subscriptions that do not). On Chromium that notice stays up (see
// CHROMIUM); elsewhere it is closed after a second.
function resolvedPush(d){
  var tag=String(d.tag||'secret-resolved').slice(0,64),t0=Date.now();
  var words={approved:'Approved',denied:'Denied',expired:'Expired',failed:'Failed',released:'Released'};
  var word=Object.prototype.hasOwnProperty.call(words,d.status)?words[d.status]:'Closed';
  var name=String(d.name||'').slice(0,120);
  delete T0[tag];
  function closeAll(){return self.registration.getNotifications({tag:tag}).then(function(ns){
    ns.forEach(function(n){try{n.close();}catch(x){}});return ns.length;},function(){return 0;});}
  var title=word+(name?': '+name:'');
  var pre=CHROMIUM?sweepResolved(tag):Promise.resolve();
  var p=pre.then(function(){return self.registration.getNotifications({tag:tag}).then(function(old){return old.length;},
    function(){return 0;});}).then(function(had){
    return self.registration.showNotification(title,{body:'',tag:tag,
      renotify:false,silent:!CHROMIUM,requireInteraction:false,data:{url:'/',resolved:true}}).then(function(){
      if(CHROMIUM)return hold();
      return new Promise(function(res){setTimeout(res,1000);}).then(closeAll);
    }).then(function(){
      return rep('resolved',{ok:true,tag:tag,note:String(d.status||'').slice(0,12)+(had?'':' none')+(CHROMIUM?' kept':''),
        ms:Date.now()-t0});
    },function(err){
      return minimalShow(tag,title).then(function(ok){
        return hold().then(function(){return rep('resolved',{ok:false,tag:tag,err:em(err),note:ok?'fallback':'nofallback',ms:Date.now()-t0});});});});
  });
  return p.catch(function(){});
}
self.addEventListener('push',function(e){
  var d={},parsed=true;try{d=e.data.json();}catch(x){parsed=false;}
  if(!d||typeof d!=='object'){d={};parsed=false;}
  var tag='secret-request';
  try{
  if(parsed&&d.type==='resolved'){e.waitUntil(resolvedPush(d));return;}
  tag=String(d.tag||'secret-request');var t0=Date.now();T0[tag]=t0;
  tell({type:'diag',what:'push received',v:SW_VERSION});
  var r1=Promise.all([rep('push',{ok:parsed,tag:tag}),receipt(d,'push')]);
  // Buttons: the quick prompt (quickprompt): the main one ("Allow for N min", else Approve, or "Open to enter
  // value" for a value typed on the page), then Deny, then More options, capped to what this browser/platform
  // allows (2 on most). The notification body click always opens.
  var data={url:HOME_URL(),names:String(d.body||'').slice(0,200)};
  var acts=[];
  if(d.entry)acts.push({action:'open',title:'Open to enter value'});
  if(d.token&&d.rid&&Array.isArray(d.actions)){
    data.rid=String(d.rid);data.token=String(d.token);
    if(d.actions.indexOf('grant')>=0)acts.push({action:'grant',title:String(d.grant_label||'Allow').slice(0,24)});
    else if(d.actions.indexOf('approve')>=0)acts.push({action:'approve',title:'Approve'});
    if(d.actions.indexOf('deny')>=0)acts.push({action:'deny',title:'Deny'});
  }
  if(!d.entry)acts.push({action:'open',title:'More options'});
  var mx=(self.Notification&&typeof Notification.maxActions==='number')?Notification.maxActions:2;
  acts=acts.slice(0,Math.max(mx,0));
  // Chromium: clear earlier "Approved: x" notices first (a read), then show; nothing reads the
  // displayed list after the show (see sweepResolved).
  var pre=CHROMIUM?sweepResolved(tag):Promise.resolve();
  var r2=pre.then(function(){return self.registration.showNotification(d.title||'Approval needed',{
    body:d.body||'A secret was requested',tag:tag,requireInteraction:PERSIST,
    data:data,actions:acts,renotify:true,
    timestamp:t0});}).then(function(){
      // hold the event open (Chromium) while the diag row is written; see hold()
      return Promise.all([hold(),receipt(d,'show'),rep('show',{ok:true,tag:tag,ms:Date.now()-t0,persist:PERSIST,
        note:acts.map(function(a){return a.action;}).join(',')})]);},
    function(err){
      // e.g. unsupported option: still show a plain one rather than let Chrome add its own
      return minimalShow(tag).then(function(ok){
        return Promise.all([hold(),rep('show',{ok:false,tag:tag,err:em(err),note:ok?'fallback':'nofallback',ms:Date.now()-t0})]);});});
  e.waitUntil(Promise.all([r1,r2]));
  }catch(err){
    e.waitUntil(minimalShow(tag).then(function(){return rep('show',{ok:false,tag:tag,err:em(err),note:'fallback'});}));
  }});
self.addEventListener('notificationclose',function(e){
  var early=dlog({kind:'close_event',note:'raw'});
  var tag='';try{tag=(e.notification&&e.notification.tag)||'';}catch(x){}
  try{e.waitUntil(early);e.waitUntil(rep('notificationclose',{tag:tag,note:'dismissed'}));}catch(x){}});
self.addEventListener('pushsubscriptionchange',function(e){
  e.waitUntil(rep('pushsubscriptionchange'));});
// The very first thing a click does is write a local diagnostic row (before close(),
// tell() or matchAll), and any exception is logged and answered with a plain
// openWindow, so the Settings log shows whether Chrome delivered the click at all.
self.addEventListener('notificationclick',function(e){
  var early=dlog({kind:'click_event',note:'action='+String(e.action||'-').slice(0,12)});
  try{e.waitUntil(early);onClick(e);}catch(err){
    var hm='/';try{hm=self.location.origin+'/';}catch(x){}
    try{e.waitUntil(Promise.all([rep('click_exception',{ok:false,err:em(err)}),
      self.clients.openWindow(hm).catch(function(){})]));}catch(x){}}});
function onClick(e){
  var tag=(e.notification&&e.notification.tag)||'',action=e.action||'',t0=Date.now();
  var nd=(e.notification&&e.notification.data)||{};
  try{e.notification.close();}catch(x){}
  tell({type:'diag',what:'notification clicked',v:SW_VERSION});
  var shown=T0[tag];
  function step(name,ok,err){return rep(name,{ok:ok,tag:tag,err:err?em(err):undefined,ms:Date.now()-t0});}
  // Focus an open dashboard window, else open one. Chrome only lets openWindow and
  // focus run shortly after the click (user activation), so they go FIRST; every
  // network report happens afterwards (earlier versions awaited a beacon round trip
  // before openWindow and Chrome refused it, so a closed-browser click opened nothing).
  var HOME='/';try{HOME=self.location.origin+'/';}catch(x){}
  var ORIGIN='';try{ORIGIN=new URL(HOME).origin;}catch(x){}
  // Where a click lands: the notification's own absolute same-origin url, else home.
  function target(retry){
    var u=HOME;
    try{var du=nd.url;if(du&&ORIGIN&&new URL(du).origin===ORIGIN)u=du;}catch(x){}
    return retry?u+(u.indexOf('?')<0?'?':'&')+'from=push':u;}
  function pth(u){try{return new URL(u).pathname;}catch(x){return '?';}}
  // How many windows of ours exist now (origin+path only in the log).
  function countWins(label,w){
    var d=w?(pth(w.url)+' foc='+w.focused+' vis='+w.visibilityState):'null';
    dlog({kind:'click_window',note:label+' '+d});
    return self.clients.matchAll({type:'window',includeUncontrolled:true}).then(function(cs){
      var mine=cs.filter(function(c){try{return !ORIGIN||new URL(c.url).origin===ORIGIN;}catch(x){return false;}});
      return rep('click_verify',{ok:mine.length>0,tag:tag,clients:mine.length,
        note:label+' '+mine.slice(0,3).map(function(c){return pth(c.url);}).join(',')}).then(function(){return mine.length;});
    },function(){return -1;});}
  function tapToOpen(){
    return self.registration.showNotification('Tap to open the broker',{body:'',tag:tag+'-open',
      renotify:true,requireInteraction:false,data:{url:target(false)}}).then(function(){
      return rep('click_tap_notice',{ok:true,tag:tag});},function(err){
      return rep('click_tap_notice',{ok:false,tag:tag,err:em(err)});});}
  function openAttempt(retry,why){
    dlog({kind:'click_open_call',note:((retry?'retry ':'')+(why||'')).slice(0,20)});
    var op;try{op=self.clients.openWindow(target(retry));}catch(err){op=Promise.reject(err);}
    var tm=setTimeout(function(){dlog({kind:'click_open_pending',note:'openWindow unsettled 3s'});},3000);
    return op.then(function(w){clearTimeout(tm);return w;},function(err){clearTimeout(tm);throw err;});}
  // openWindow resolving does not mean a tab is on screen (null when Chrome blocked it or
  // opened it elsewhere), so verify, then retry once, then leave a tap-to-open notice.
  function openNew(info,why){
    var first=openAttempt(false,why);
    return first.then(function(w){
      return rep('click_openwindow',{ok:!!w,tag:tag,note:(why||'')+(w?' window':' null'),ms:Date.now()-t0}).then(function(){
        var fp=Promise.resolve();
        if(w&&w.focused===false&&typeof w.focus==='function')fp=w.focus().then(function(){
          return dlog({kind:'click_refocus',ok:true});},function(err){return dlog({kind:'click_refocus',ok:false,err:em(err)});});
        return fp.then(function(){return countWins('first',w);});});
    },function(err){
      return rep('click_openwindow',{ok:false,tag:tag,err:em(err),note:why||'',ms:Date.now()-t0}).then(function(){return 0;});
    }).then(function(n){
      if(n>0)return rep('click_outcome',{ok:true,tag:tag,state:'opened',ms:Date.now()-t0});
      return openAttempt(true,why).then(function(w2){return countWins('retry',w2);},function(err){
        return rep('click_openwindow',{ok:false,tag:tag,err:em(err),note:'retry',ms:Date.now()-t0}).then(function(){return 0;});
      }).then(function(n2){
        if(n2>0)return rep('click_outcome',{ok:true,tag:tag,state:'opened-retry',ms:Date.now()-t0});
        return tapToOpen().then(function(){return rep('click_outcome',{ok:false,tag:tag,state:'failed',ms:Date.now()-t0});});});
    });
  }
  function openApp(){return self.clients.matchAll({type:'window',includeUncontrolled:true}).then(function(cs){
    var paths=cs.slice(0,5).map(function(c){try{return new URL(c.url).pathname;}catch(x){return '?';}});
    var info={tag:tag,action:action,clients:cs.length,client_paths:paths};
    if(shown)info.ms=Date.now()-shown;
    var pick=null;
    for(var i=0;i<cs.length;i++){
      if(!('focus' in cs[i]))continue;
      var p='';try{p=new URL(cs[i].url).pathname;}catch(x){}
      if(!pick||p==='/')pick=cs[i];}
    if(!pick)return openNew(info,'none open').then(function(){return rep('notificationclick',info);});
    var pp='';try{pp=new URL(pick.url).pathname;}catch(x){}
    var fp;try{fp=pick.focus();}catch(err){fp=Promise.reject(err);}
    return fp.then(function(f){
      try{(f||pick).postMessage({type:'poll'});}catch(x){}
      var nav=(pp!=='/'&&'navigate' in pick)?pick.navigate('/').then(function(){
        return step('click_navigate',true);},function(err){return step('click_navigate',false,err);}):null;
      return Promise.all([nav,step('click_focus',true),rep('notificationclick',info)]).then(function(){
        return rep('click_outcome',{ok:true,tag:tag,state:'focused',ms:Date.now()-t0});});
    },function(err){
      return openNew(info,'focus failed').then(function(){
        return Promise.all([step('click_focus',false,err),rep('notificationclick',info)]);});
    });
  }).catch(function(err){
    return openNew({tag:tag},'matchAll failed');
  }).catch(function(){});}
  // Approve / Deny straight from the notification: one POST with the single-use
  // token from the payload; the reply is a short follow-up notification.
  function followUp(text,ok){
    var o={body:'',tag:tag,renotify:true,requireInteraction:false,data:{url:'/'}};
    if(ok){
      return self.registration.showNotification(text,o).then(function(){
        return new Promise(function(res){setTimeout(function(){
          self.registration.getNotifications({tag:tag}).then(function(ns){
            ns.forEach(function(n){try{n.close();}catch(x){}});res();},function(){res();});
        },4000);});},function(){});
    }
    o.requireInteraction=PERSIST;
    return self.registration.showNotification(text,o).catch(function(){});
  }
  function decideFlow(){
    var verb=action==='grant'?'grant':action==='approve'?'approve':'deny',
        done=action==='grant'?'Allowed':action==='approve'?'Approved':'Denied';
    var names=String(nd.names||'').slice(0,120);
    rep('action_click',{tag:tag,action:action,ok:!!nd.token});
    if(!nd.token||!nd.rid){
      rep('action_decide',{tag:tag,action:action,ok:false,note:'no token',ms:Date.now()-t0});
      return followUp('Could not '+verb+' - tap to review',false);}
    return fetch('/push/decide',{method:'POST',credentials:'same-origin',redirect:'manual',
      headers:{'Content-Type':'application/json','X-Requested-With':'asb'},
      body:JSON.stringify({rid:nd.rid,token:nd.token,decision:verb})}).then(function(r){
        var ok=r.status===200;
        return rep('action_decide',{tag:tag,action:action,ok:ok,
          note:'http '+r.status+(r.type==='opaqueredirect'?' redirect':''),ms:Date.now()-t0}).then(function(){
          return ok?followUp(done+(names?': '+names:''),true):followUp('Could not '+verb+' - tap to review',false);});
      },function(err){
        return rep('action_decide',{tag:tag,action:action,ok:false,err:em(err),note:'network',
          ms:Date.now()-t0}).then(function(){return followUp('Could not '+verb+' - tap to review',false);});
      }).catch(function(){});
  }
  if(action==='approve'||action==='deny'||action==='grant')e.waitUntil(decideFlow());
  else e.waitUntil(openApp());}
// Settings page probes: {type:'version'} is answered with the running version
// (echoing the caller's id); {type:'skip'} lets a waiting worker take over now.
self.addEventListener('message',function(e){
  var d=e.data||{};
  if(d.type==='version'){
    var m={type:'version',v:SW_VERSION,id:d.id};
    try{if(e.source)e.source.postMessage(m);else tell(m);}catch(x){}
  }else if(d.type==='skip'){e.waitUntil(self.skipWaiting());
  }else if(d.type==='diag'){
    e.waitUntil(dread().then(function(rows){
      var m={type:'diaglog',v:SW_VERSION,id:d.id,rows:rows};
      try{if(e.source)e.source.postMessage(m);else tell(m);}catch(x){}}));}});
"""
_SERVICE_WORKER = _SERVICE_WORKER.replace("__SW_VERSION__", SW_VERSION)

RECEIPT_BODY_MAX = 256         # bytes: {"r": <64 chars>, "k": "show"} fits several times over
RECEIPT_READ_S = 5             # seconds an unauthenticated receipt body may take to arrive
_PATH_CHARS = re.compile(r"/[A-Za-z0-9._~/-]*")


def _canonical_path(raw):
    """True when the request target's path is in canonical form: starts with "/", only unreserved characters
    (no percent escapes), no empty segment but a trailing one, no "." or ".." segment."""
    path = raw.split("?", 1)[0]
    if not _PATH_CHARS.fullmatch(path):
        return False
    segs = path[1:].split("/")
    return all(seg not in (".", "..") and (seg or i == len(segs) - 1) for i, seg in enumerate(segs))


def _ago(ts, now=None):
    """`ts` (epoch seconds) for a status line: "just now", "4 min ago", "3 h ago", or a UTC date."""
    now = time.time() if now is None else now
    d = max(0, now - (ts or 0))
    if d < 60:
        return "just now"
    if d < 3600:
        return f"{int(d // 60)} min ago"
    if d < 86400:
        return f"{int(d // 3600)} h ago"
    return time.strftime("on %Y-%m-%d at %H:%M UTC", time.gmtime(ts or 0))


def _ago_html(ts, now=None):
    """_ago as markup: a time over a day old is a <time> in the viewer's zone (UTC without JavaScript)."""
    now = time.time() if now is None else now
    if ts and now - ts >= 86400:
        return "on " + localtime_mod.tag(ts, "dt")
    return html.escape(_ago(ts, now))


def _delivery_lines(broker, now=None):
    """HTML lines (escaped) on how approval prompts reach the approver: when each approver app device last
    checked in, and each push device that stopped confirming. [] when there is nothing to say."""
    e = html.escape
    out = []
    if broker.approver is not None:
        devs = broker.approver.feed.devices()
        for d in devs[:5]:
            out.append(f"Approver app last seen {e(str(d['device']))} "
                       f"{'now (connected)' if d['polling'] else _ago_html(d['last_seen'], now)}.")
        if not devs:
            out.append("No approver app has checked in since the broker started.")
    if broker.push is not None:
        for d in broker.push.devices():
            if d.get("unconfirmed_since"):
                out.append(f"{e(_agent_label(d['agent']))} ({e(str(d['user']))}) has not confirmed pushes since "
                           f"{localtime_mod.tag(d['unconfirmed_since'])}.")
    return out


def _agent_label(ua):
    ua = ua or ""
    for token, name in (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"),
                        ("Safari/", "Safari")):
        if token in ua:
            browser = name
            break
    else:
        return "Unknown browser"
    for token, name in (("Windows", "Windows"), ("Mac OS X", "macOS"), ("Android", "Android"),
                        ("iPhone", "iPhone"), ("iPad", "iPad"), ("Linux", "Linux")):
        if token in ua:
            return f"{browser} on {name}"
    return browser


# The favicon and the header logo: assets/logo/logo-square.svg with rounded corners (generated by tools/make_icon.py).
_ICON = ("data:image/svg+xml," +            # tools/make_icon.py; '#' and '"' never appear raw in the URI
         urllib.parse.quote(icon_mod.SVG.replace('"', "'"), safe=" =:/',.-"))
_LOGO_CSS = f'.logo{{background:url("{_ICON}") center/contain no-repeat}}'    # the header logo

# Manual reload for the home-screen app (it has no browser chrome); shown by the page script in
# standalone mode only, so a normal tab's header is unchanged.
_RELOAD_BTN = ("<button type=button id=asb-reload class=rl hidden aria-label='Reload this page' "
               "title='Reload this page'><svg viewBox='0 0 24 24' aria-hidden=true>"
               "<path d='M20 11a8 8 0 1 0-2.3 5.7'/><path d='M20 4v7h-7'/></svg></button>")
_SIGNED_OUT = ("<div id=signedout class='flash offline signedout' role=alert hidden>"
               "<span>Your session expired. Sign in again.</span>"
               "<button type=button id=so-btn class='btn approve'>Sign in again</button></div>")

# Page colours for the status bar / address bar: the header surface (--card) in each scheme.
_THEME_LIGHT, _THEME_DARK = "#ffffff", "#171d26"
_MANIFEST = {
    "name": "Agent Secret Broker", "short_name": "Secret Broker", "description": "Approve secret requests",
    "start_url": "/", "scope": "/", "display": "standalone",
    "background_color": _THEME_LIGHT, "theme_color": _THEME_LIGHT,
    "icons": [{"src": "/apple-touch-icon.png", "sizes": "180x180", "type": "image/png", "purpose": "any"},
              {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
              {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"}],
}
_ICON_PNG_URI = "data:image/png;base64," + base64.b64encode(icon_mod.PNG).decode()
_PNG_ICONS = {"/apple-touch-icon.png": icon_mod.PNG, "/icon-192.png": icon_mod.PNG_192, "/icon-512.png": icon_mod.PNG_512}

_TABS = (("requests", "/", "Requests"), ("policies", "/policies", "Policies"),
         ("credentials", "/credentials", "Credentials"), ("clients", "/clients", "Clients"), ("settings", "/settings", "Settings"))


def _chrome(tab, badge, user):
    who = f"<span class=who>{emailsafe_mod.text(user)}</span>" if user else ""
    head = ("<header class=top><div class=bar><span class=logo aria-hidden=true></span>"
            "<b class=brand>Agent Secret Broker</b><span class='pill ok'>&#9679; online</span>"
            f"{who}{_RELOAD_BTN}</div></header>")
    if tab is None:
        return head
    links = "".join(
        f"<a href='{href}'{' class=on' if key == tab else ''}>{label}"
        + (f" <span class=count>{badge}</span>" if key == "requests" and badge else "") + "</a>"
        for key, href, label in _TABS)
    return head + f"<nav class=tabs>{links}</nav>"


def _small_count(raw):
    """A count from a query parameter for a note (0..MAX_PENDING-ish digits only; anything else 0)."""
    return int(raw) if isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 3 else 0


def _page(h, code, body, wide=False, nav=True, script=None, tab=None, badge=0, user=""):
    nonce = secrets.token_urlsafe(16)
    scr = f"<script nonce='{nonce}'>{script}</script>" if script else ""
    # times in the viewer's zone, before the page's own scripts (a page with the header may get times from a poll)
    lt = f"<script nonce='{nonce}'>{localtime_mod.JS}</script>" if nav or " data-lt=" in body else ""
    if nav:             # signed-out handling + the reload button live on every page with the header
        page = json.dumps({"get": getattr(h, "command", "GET") == "GET"})
        scr = f"<script nonce='{nonce}'>window.ASB_PAGE={page};{_SESSION_JS}</script>" + scr
    pcfg = getattr(h, "presence_page_cfg", None) if nav else None
    if pcfg:            # enabled: every approval page sends the presence heartbeat
        scr += (f"<script nonce='{nonce}'>window.ASB_PRESENCE={json.dumps(pcfg)};{_PRESENCE_JS}</script>")
    yolo_bar = getattr(h, "yolo_banner", "") if nav else ""
    if yolo_bar:        # YOLO mode is on: the loud banner on every page, counting down
        scr += f"<script nonce='{nonce}'>{yolo_mod.JS}</script>"
    csp = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; connect-src 'self'; manifest-src 'self'; "
           f"base-uri 'none'; frame-ancestors 'none'; worker-src 'self'; script-src 'nonce-{nonce}'")
    raw = ("<!doctype html><html lang=en><meta charset=utf-8>"
           "<meta name=viewport content='width=device-width,initial-scale=1,viewport-fit=cover'>"
           "<meta name=color-scheme content='light dark'>"
           f"<meta name=theme-color content='{_THEME_LIGHT}' media='(prefers-color-scheme: light)'>"
           f"<meta name=theme-color content='{_THEME_DARK}' media='(prefers-color-scheme: dark)'>"
           "<meta name=apple-mobile-web-app-capable content=yes><meta name=mobile-web-app-capable content=yes>"
           "<meta name=apple-mobile-web-app-status-bar-style content=default>"
           "<meta name=apple-mobile-web-app-title content='Secret Broker'>"
           "<title>Agent Secret Broker</title>"
           f"<link rel=icon href=\"{_ICON}\">"
           f"<link rel=apple-touch-icon sizes=180x180 href=\"{_ICON_PNG_URI}\">"
           "<link rel=manifest href=/manifest.webmanifest crossorigin=use-credentials>"
           f"<style>{_CSS}{_LOGO_CSS}{scripts_mod.CSS}{details_mod.CSS}{proposals_mod.CSS}{rulesprop_mod.CSS}{credreq_mod.CSS}{oauth2login_mod.CSS}{crededitor_mod.CSS}{peek_mod.CSS}{clients_mod.CSS}{clientspage_mod.CSS}{sessions_mod.CSS}{plans_mod.CSS}{yolo_mod.CSS}</style><body>{yolo_bar}{_chrome(tab, badge, user) if nav else ''}"
           f"<main class='{'wide' if wide else 'narrow'}'>{_SIGNED_OUT if nav else ''}{body}</main>{lt}{scr}</body></html>")
    raw = emailsafe_mod.shield(raw).encode()        # user@host text must survive an address-rewriting edge proxy
    h.send_response(code)
    h.send_header("Content-Type", "text/html; charset=utf-8")
    h.send_header("Content-Length", str(len(raw)))
    h.send_header("Cache-Control", "no-store")
    h.send_header("X-Frame-Options", "DENY")
    h.send_header("Content-Security-Policy", csp)
    h.end_headers()
    h.wfile.write(raw)


def _mint_value(sa, out):
    """(value, None) for the value `--store-as` names in a response (`out` as _exchange returns it), or (None, why).
    Only a 2xx answer, a whole text body for json:, and a value the vault and the masker can hold."""
    if not 200 <= out["status"] < 300:
        return None, f"the server answered {out['status']}"
    if sa["kind"] == "header":
        value = next((v for k, v in out["headers"].items() if k.lower() == sa["arg"]), None)
    elif "body" not in out or out.get("truncated"):
        return None, "the response body is not whole JSON text"
    else:
        try:
            value = sessions_mod.json_value(json.loads(out["body"]), sa["arg"])
        except ValueError:
            return None, "the response body is not JSON"
    if value is None:
        return None, f"{sa['from']} is not in the response"
    if not isinstance(value, str) or "\x00" in value or len(value.encode()) > MAX_STORE_VALUE:
        return None, "the value cannot be stored"
    if len(value.encode()) < masking.MIN_LEN:
        return None, f"the value is shorter than {masking.MIN_LEN} bytes (too short to mask)"
    return value, None


def _store_as_text(sa):
    """"then stores json:$.key as new credential NAME for a.com" (plain text, every part validated)."""
    return f"then stores {sa['from']} as new credential {sa['name']} for {', '.join(sa['hosts'])}"


def _host_change_text(sp):
    """": add a.com, b.com; remove c.com" for a host-change update (plain text, hosts are validated names)."""
    parts = [f"{verb} {', '.join(sp[key])}" for verb, key in (("add", "add_hosts"), ("remove", "remove_hosts"))
             if sp.get(key)]
    return ": " + "; ".join(parts)


def _describe_tls(name, tc):
    """(what_html, note_html) of a TLS pin change: the credential, each host with its new pin and where the pin
    came from, the pins now and after. Every part is a validated host or 64 hex digits."""
    e = html.escape
    now = (f"<code>{e(tlspin_mod.shows(tc['before']))}</code>" if tc["before"] else
           "none (verification is off)" if tc["verify_before"] is False else "none")
    if tc["mode"] == "ca":
        return (f"<b>STOP PINNING THE TLS CERTIFICATE</b> of {credlinks_mod.link(name)}<br>"
                f"Hosts: {e(', '.join(tc['hosts']))}<br>"
                f"Pinned now: {now}<br>"
                "After: no pin; the certificate must be signed by a certificate authority this broker trusts and "
                "match the host name",
                "A self-signed certificate (most home devices) will then be refused. Approve only if the server "
                "now has a certificate from a public or trusted authority, such as Let's Encrypt. The value does "
                "not change. This will not run without your approval.")
    rows = "".join(
        f"<br>{e(tlspin_mod.entry_text(p))}: new pin <code>{e(tlspin_mod.show(p['fp']))}</code> "
        f"({e(tlspin_mod.source_text(p))})" for p in tc["pins"])
    keep = "<br>The current pins are kept as well" if tc["keep_old"] else ""
    return (f"<b>CHANGE THE TLS PIN</b> of {credlinks_mod.link(name)}{rows}<br>"
            f"Pinned now: {now}<br>"
            f"Pinned after: <code>{e(tlspin_mod.shows(tc['after']))}</code>{keep}<br>"
            f"Every host of this credential accepts the pins after: {e(', '.join(tc['hosts']))}",
            "The broker will send this credential only to a server that presents one of the pinned certificates. "
            "Approve if you expected this server's certificate to change (it was renewed or replaced); check the "
            "fingerprint against the device if you can. The value does not change. This will not run without "
            "your approval.")


def _describe(req):
    """(what_html, note_html) for a request, escaped."""
    if req.mode == "http":
        dl = f"<br><b>{html.escape(downloads_mod.MARK)}</b>" if req.spec.get("download") else ""
        sa = req.spec.get("store_as")
        if sa:
            dl += (f"<br><b>CREATES A NEW CREDENTIAL</b> {html.escape(sa['name'])} from the response "
                   f"({html.escape(sa['from'])})<br>Usable only for: {html.escape(', '.join(sa['hosts']))}"
                   f"<br>Variable: {html.escape(sa['var'])}; vault item: {html.escape(sa['item'])}")
            return (f"{html.escape(details_mod._clean(req.spec['method']))} "
                    f"{html.escape(details_mod._clean(req.spec['url']))}{dl}",
                    "The broker will make this call itself, then store the value it names as a new credential. "
                    "Neither the credential used nor the new value ever reaches the agent: the value is masked in "
                    "the response, and the body is withheld if the value is not found.")
        return (f"{html.escape(details_mod._clean(req.spec['method']))} {html.escape(details_mod._clean(req.spec['url']))}{dl}",
                "The broker will make this call itself; the secret never leaves it.")
    if req.mode == "store":
        sp = req.spec
        if sp.get("hosts_after") is not None:
            return (f"<b>CHANGE ALLOWED HOSTS</b> of {credlinks_mod.link(req.names[0])}<br>"
                    f"{html.escape(_host_change_text(sp)[2:])}<br>"
                    f"Allowed after: {html.escape(', '.join(sp['hosts_after']))}",
                    "The agent will be able to send this credential to the hosts added and no longer to "
                    "the hosts removed. The value does not change. This will not run without your approval.")
        if sp.get("tls_change") is not None:
            return _describe_tls(req.names[0], sp["tls_change"])
        hosts = (f"<br>Usable only for: {html.escape(', '.join(sp['allowed_hosts']))}"
                 if sp.get("allowed_hosts") else "<br>Hosts and mapping stay unchanged")
        key = f", key: {html.escape(sp['key'])}" if sp.get("key") else ""
        return (f"<b>{html.escape(sp['op'].upper())}</b> credential in the vault<br>"
                f"Item: {html.escape(sp['item'])}, field: {html.escape(sp['field'])}{key}{hosts}<br>"
                f"New value: {sp['value_bytes']} bytes (never displayed)",
                "An update replaces the current value; the old one is kept in the item's "
                "previous_value field. This will not run without your approval.")
    if req.mode == "guidance":
        return proposals_mod.describe_html(req)
    if req.mode == "rules":
        return rulesprop_mod.describe_html(req)
    if req.mode == "credential":
        return credreq_mod.describe_html(req)
    if req.mode == "plan":
        return plans_mod.describe_html(req)
    if req.mode == "session":
        return (ws_mod if req.spec.get("kind") == "ws" else sessions_mod).describe_html(req)
    if req.mode == "ws_message":
        return ws_mod.held_describe_html(req)
    if req.mode == "sudo":
        return sudo_mod.describe_html(req)
    if req.mode == "exec":
        return exec_mod.describe_html(req)
    if req.mode == "ssh_sign":
        host = "".join("<br>" + html.escape(x) for x in sshkey.host_lines(req.spec.get("host")))
        h = req.spec.get("host") or {}
        addr = next((n for n in list(h.get("names") or []) + list(h.get("saved") or [])
                     if machines_mod.is_ip(n)), None) if h.get("fp") else None
        name_it = (" " + machines_mod.name_link(addr, h.get("fp"))) if addr and not h.get("machine") else ""
        return (f"<strong>{html.escape(req.spec['ssh'].get('headline') or req.spec['ssh']['text'])}</strong>{name_it}"
                f"<br><small class=muted>Technical details: key <code>{html.escape(req.spec['fingerprint'])}</code>; "
                f"{html.escape(req.spec['ssh']['text'])}{host}</small>",
                "The private key stays in the broker; only the signature goes back. "
                "Advisory: the request text is what the client sent. A verified server means "
                "the other end holds that host key for this session, not that it is the host "
                "you expect; the destination is only what the client said.")
    return ("run <code>" + html.escape(" ".join(req.spec.get("argv") or [])) + "</code>"
            + scripts_mod.card_html(req.spec.get("scripts")),
            "Advisory only: the secret is released to the requesting host and the "
            "command shown is what it <em>said</em> it would run.")


_REASON_TEXT = {
    "rejected": "the AI reply failed a safety or consistency check",
    "timeout": "the AI model took too long",
    "error": "the AI model call failed",
    "rate_limited": "too many descriptions were being written at once",
    "empty": "the AI model returned nothing (its token budget may have run out)",
    "truncated": "the AI reply was cut off",
    "not_sent": "SSH signing data is never sent to a model",
    "disabled": "AI descriptions are switched off",
    "pending": "the AI description is still being written; this line is replaced when it arrives",
}


def _reason_note(reason, rule):
    """Human-view note naming why a plain line was used. Fixed class and rule names only,
    never the rejected text; callers show it on the dashboard and history, never to agents."""
    word = re.compile(r"^[a-z_]{1,32}$")
    if not isinstance(reason, str) or not word.match(reason):
        return ""
    note = f" Reason: {_REASON_TEXT.get(reason, reason)} ({reason}"
    if isinstance(rule, str) and word.match(rule):
        note += f", check: {rule}"
    return note + ")."


def _info_icon(model, source=None, reason=None, rule=None):
    """The (i) icon whose tooltip says which model wrote a description (or that
    a plain line was built from the request details, with no model involved, and why)."""
    if source == "deterministic":
        tip = html.escape("Built from the request details; no AI model was used."
                          + _reason_note(reason, rule))
    else:
        tip = html.escape(f"Generated by {model or 'an AI model'} based on the request.")
    # data-tip drives the CSS tooltip (hover, focus, tap); no title attribute, or the
    # browser would draw its own second tooltip on top
    return (f'<button type=button class=info aria-label="{tip}" data-tip="{tip}">i</button>')


def _facts_html(req):
    """Design v2: what an approver needs to decide, above everything else on a card. The credential is the card's
    heading; this adds the risk (a solid badge), the description (marked AI when a model wrote it from
    agent-influenced text) and the machine asking. Everything else is under Advanced (_advanced_html)."""
    e = html.escape
    f = prompt_mod.facts(req)
    if req.mode == "plan":
        badge = ""
    elif not req.risk:
        badge = "<span class='rbadge assessing'>Assessing risk...</span>"
    else:
        lvl = req.risk["level"] if req.risk.get("level") in risk_mod.LEVELS else "high"
        badge = f"<span class='rbadge {lvl}'>{e(prompt_mod.risk_word(lvl))}</span>"
    desc = e(f["description"])
    if f["ai"]:
        desc = ("<span class=aitag title='Written by an AI model from the request; the agent can influence it'>"
                "AI</span> " + desc)
        if req.summary_pending:
            desc += " <small class=muted>(model description pending)</small>"
    c = getattr(req, "client", None) or {}
    who = c.get("name")
    peer = getattr(req, "peer", None)
    where = machines_mod.peer_html(peer, getattr(req, "peer_name", None)) if peer else ""
    if where.startswith("Connected from "):
        where = where[len("Connected from "):]
    mach = (f"<b>{e(who)}</b>" + (f" <span class=muted>at</span> {where}" if where else "")) if who else (
        where or e(f["machine"]))
    tc = (req.spec or {}).get("tls_change") if req.mode == "store" else None
    pins = f"<div class=box>{_describe_tls(req.names[0], tc)[0]}</div>" if tc is not None else ""
    return (f"<div class=facts>{badge}<p class=fdesc>{desc}</p>"
            f"<p class=fmach><span class=flab>Machine</span> {mach}</p>{pins}</div>")


def _advanced_html(inner):
    """The investigation details (risk reasons, the full summary, client and source, request details), collapsed."""
    return f"<details class=adv><summary>Advanced</summary>{inner}</details>"


def _risk_html(req):
    if not req.risk:        # the assessment has not been attached yet: say so, never guess a level
        return ("<div class='risk assessing'><b>ASSESSING</b>"
                "<small>rating this request...</small></div>")
    lvl = req.risk["level"]
    out = (f"<div class='risk {lvl}'><b>{lvl.upper()} RISK</b><small>"
           + html.escape("; ".join(req.risk["reasons"]) if req.risk else "") + "</small></div>")
    if req.summary:
        out += (f"<p>{'Summary' if req.summary_source == 'deterministic' else 'AI summary'} "
                f"{_info_icon(req.summary_model, req.summary_source, req.summary_reason, req.summary_rule)}:<br>"
                f"<i class=sumtxt>{html.escape(req.summary)}</i>"
                + (" <small class=muted>(model description pending)</small>" if req.summary_pending else "")
                + "</p>")
    if req.late_rating:
        out += ("<p><small class=muted>The rating model later said "
                f"{html.escape(req.late_rating.upper())} (rated later). The request is still handled as "
                f"{html.escape(req.risk['level'].upper())}.</small></p>")
    return out


def _host_list(hosts):
    """An allowed_hosts value as the host-change checks compare it: sorted, lower case."""
    return sorted(h.lower() for h in hosts or [] if isinstance(h, str))


def _host_refusal(host, blocked, count):
    """The refusal of an http request whose host a credential does not allow: names the credential(s) that do
    not allow it and, for a call with several, says that each one must."""
    msg = f"host {httpcheck.clip(host, 100)} is not allowed for {','.join(blocked)}"
    if count > 1:
        msg += (" (a call with several credentials needs every one of them to allow the host; "
                "`asb list` shows each one's hosts)")
    return msg


def _iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


_CHANNEL_LABEL = {"dashboard": "web dashboard", "push": "browser push notification",
                  "ha": "Home Assistant", "link": "approval link", "telegram": "Telegram"}
_MODE_LABEL = {"http": "web", "env": "run-with-secret", "ssh_sign": "ssh signing",
               "guidance": "guidance proposal", "rules": "policy proposal", "credential": "credential request", "plan": "plan",
               "session": "http session", "sudo": "root command", "exec": "remote command",
               "ws_message": "WebSocket message"}
_CLIENT_NOTES = {"planrevoked": "Plan revoked: it stops matching before its next call.",
                 "plangone": "That plan is no longer active.", "sesrevoked": "Session revoked. Its next call fails.",
                 "sesgone": "That session had already ended.", "renamed": "Client renamed.", "revoked": "Client revoked. Its next request fails.",
                 "revokedmem": "Client revoked in memory, but the client list could not be saved; it is "
                               "retried, and the revoke is lost on a restart until it is saved.",
                 "removed": "Removed from the list.",
                 "rulerevoked": "Rule revoked.", "grantsrevoked": "Timed grants revoked.", "rulegone": "That rule no longer exists.", "rulefail": "Could not revoke the rule.",
                 "disabled": "Client disabled: every request is refused until you enable it again.",
                 "disabledmem": "Client disabled in memory, but the client list could not be saved; it is retried, and a restart before then leaves it active.",
                 "enabled": "Client enabled.", "enabledmem": "Client enabled in memory, but the client list could not be saved; "
                 "it is retried, and a restart before then leaves it disabled.",
                 "notdisabled": "That client is not disabled.", "isrevoked": "That client is revoked, which is permanent.", "taken": "That name is taken or not allowed.",
                 "nosave": "Could not save the client list.", "missing": "No such client.",
                 "active": "Only a revoked client can be removed.",
                 "adminon": "Admin read is on: this client can read the admin views (asb admin) until it ends.",
                 "adminoff": "Admin read is off for that client.",
                 "adminbad": "Admin read was not changed: choose 8 hours, 7 days or off.",
                 "adminnotact": "Admin read can only be turned on for an active client."}
_AUTO_LABEL = {"none": "off (every request asks a human)", "low": "up to low risk",
               "medium": "up to medium risk",
               "high": "any risk level, including requests with no model verdict"}


def _approve_actions(broker, req):
    """The decision controls of a pending request, with the server-name block of an SSH login first."""
    return _server_name_html(broker, req) + _decision_controls(broker, req)


def _server_name_html(broker, req):
    """"Save this name" on an ssh_sign card (approval-options.md, 8.4): the server proved its host key and the client
    suggested a name the directory does not have for it. A label only: it is saved, with its tick, whatever the
    decision, and changes no rule, grant or pin. A suggestion naming a server saved under another key gets the red
    mismatch banner and the "rekeyed" choice instead."""
    naming = broker.server_naming(req)
    if naming and naming.get("pinned_mismatch") and naming["suggested"]:
        e = html.escape
        return (f"<div class='sname bad' role=alert><strong>The client says {e(naming['suggested'])}, but a key's known "
                f"hosts pin {e(naming['suggested'])} to host key <code>{e(', '.join(naming['pinned_mismatch'][:3]))}"
                f"</code> and this server presents <code>{e(req.spec['host']['fp'])}</code>.</strong> This is what a "
                "man-in-the-middle looks like (or a reinstalled server whose pin was not updated). The name cannot be "
                "saved here: if the server was reinstalled, change the pin on the credential's Policies page.</div>")
    if not naming or not naming["offer"]:
        if naming and naming["unreadable"]:
            return ("<p class=scope><small class=muted>The client suggested a name that cannot be saved: "
                    f"{html.escape(naming['unreadable'])}</small></p>")
        return ""
    e = html.escape
    host = req.spec["host"]
    fp, sugg = host["fp"], naming["suggested"]
    check = ("<small class=muted>Compare it with the server before saving: <code>ssh-keygen -lf "
             "/etc/ssh/ssh_host_ed25519_key.pub</code> on the server (or the key file of this type).</small>")
    if naming["offer"] == "replace":
        olds = ", ".join(naming["mismatch"][:3])
        return (f"<div class='sname bad' role=alert><strong>The client says {e(sugg)}, but {e(sugg)} is saved with "
                f"host key <code>{e(olds)}</code> and this server presents <code>{e(fp)}</code>.</strong> "
                "This is what a reinstalled server looks like, and also what a man-in-the-middle looks like. "
                f"{check}<input type=hidden name=server_name_action value=replace>"
                f"<input type=hidden name=server_name value='{e(sugg)}'>"
                f"<label><input type=checkbox name=server_name_ok value=1> This is {e(sugg)} now (rekeyed): I "
                "compared the fingerprint. Move the name to this key.</label> "
                "<small class=muted>Leave it unticked to keep the saved name. Either way this changes no rule, "
                "grant, pin or allowed server.</small></div>")
    if naming["offer"] == "add":
        shown = ", ".join(serverdir_mod.shown_names(naming))
        return (f"<div class=sname><small class=muted>Known as {e(shown)}; the client suggested {e(sugg)}.</small>"
                "<input type=hidden name=server_name_action value=add>"
                f"<input type=hidden name=server_name value='{e(sugg)}'>"
                f"<label><input type=checkbox name=server_name_ok value=1> Also call it {e(sugg)} "
                "(I compared the fingerprint)</label></div>")
    return (f"<div class=sname><strong>Save this name?</strong> This server's host key is <code>{e(fp)}</code>. "
            f"{check}<input type=hidden name=server_name_action value=save>"
            f"<label>Name <input name=server_name value='{e(sugg)}' maxlength=253 autocomplete=off "
            "spellcheck=false aria-label='Name to save for this server'></label> "
            "<label><input type=checkbox name=server_name_ok value=1> I compared the fingerprint: save the name "
            "with my decision</label> <small class=muted>A label for cards and history only; it allows nothing."
            "</small></div>")


MACHINES_FORM_LIMIT = 512 * 1024      # a pasted JSON import (form-encoded)


def _machines_section(store, csrf, prefill=None):
    """Policies > Machines: friendly names for addresses and host keys (labels on cards, notifications and history;
    nothing decides on them), an agent's waiting proposals, and a JSON import."""
    e = lambda v: html.escape(str(v), quote=True)     # noqa: E731
    tok = f"<input type=hidden name=csrf value='{e(csrf)}'>"
    prefill = prefill or {}
    addr = machines_mod.clean_address(prefill.get("address") or "") or ""
    fp = machines_mod.clean_fp(prefill.get("fp") or "") or ""
    out = ["<h2 id=machines>Machines</h2><p class=hint>Names for the machines behind IP addresses, host names and SSH "
           "host keys, so a card says <i>frigate-server-v2 (10.0.1.175)</i> instead of an address. They are labels "
           "only: no rule, grant, pin or allowed host reads them. An agent can only propose names "
           "(<code>asb hosts import</code>); a proposal waits here until you apply it.</p>"]
    for st in store.staged():
        prev = machines_mod.MachineDir.preview(st["entries"], store.entries())
        rows = []
        for p in prev:          # every entry, in full: what is applied is exactly what is shown
            change = {"new": "new", "changed": "changed", "same": "already listed"}[p["status"]]
            parts = []
            if p["adds"]:       # #135 review S2: what an agent adds to a machine you named, by name
                addrs = [x for x in p["adds"] if not x.startswith("SHA256:")]
                keys = [x for x in p["adds"] if x.startswith("SHA256:")]
                what = ", ".join(e(x) for x in addrs)
                if keys:
                    what += (" and " if addrs else "") + (f"{len(keys)} host key{'' if len(keys) == 1 else 's'} ("
                                                        + ", ".join(f"<code class=fp>{e(k)}</code>" for k in keys)
                                                        + ")")
                parts.append(f"<span class='pill warn'>adds {what} to {e(p['name'])}</span>")
            if p["takes"]:
                parts.append("<span class='pill warn'>takes "
                             + ", ".join(f"{e(x)} from {e(n)}" for x, n in p["takes"]) + "</span>")
            if parts:
                change = " ".join(parts)
            fps = "".join(f"<br><code class=fp>{e(f)}</code>" for f in p["fingerprints"])
            note = f"<br><small class=muted>note: {e(p['note'])}</small>" if p.get("note") else ""
            rows.append(f"<tr><td data-label=Machine>{e(p['name'])}{note}</td>"
                        f"<td data-label=Addresses>{e(', '.join(p['addresses']) or '-')}{fps}</td>"
                        f"<td data-label=Change>{change}</td></tr>")
        moves = sum(1 for p in prev if p["takes"])
        adds = sum(1 for p in prev if p["adds"])
        warn = "".join(
            [f"<b>{moves} entr{'y moves' if moves == 1 else 'ies move'} an address or host key away from a machine "
             "you named.</b> " if moves else "",
             f"<b>{adds} entr{'y adds' if adds == 1 else 'ies add'} an address or host key to a machine you named"
             "</b> (it would then show that name). " if adds else ""])
        warn = f"<p class=hint>{warn}Check those before applying.</p>" if warn else ""
        # the label is the agent's free text: quoted and said to be its words, never read as yours
        label = (f": <q>{e(st['label'])}</q> <small class=muted>(the agent's words)</small>" if st.get("label")
                 else "")
        digest = machines_mod.MachineDir.preview_digest(st["entries"], store.entries())
        out.append(
            f"<div class=card><b>Proposed by {e(st['client'])}</b>{label} <small class=muted>"
            f"{len(st['entries'])} machine{'' if len(st['entries']) == 1 else 's'}"
            f"{' ' + localtime_mod.tag(st['at'], 'd') if st.get('at') else ''}</small>{warn}"
            f"<table class=rules><thead><tr><th>Machine</th><th>Addresses and host keys</th><th>Change</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            f"<form method=post action='/policies/machines/apply' class=inline>{tok}"
            f"<input type=hidden name=id value='{e(st['id'])}'><input type=hidden name=preview value='{digest}'>"
            f"<button class='btn approve'>Apply</button></form> "
            f"<form method=post action='/policies/machines/discard' class=inline>{tok}"
            f"<input type=hidden name=id value='{e(st['id'])}'><button class=btn>Discard</button></form></div>")
    ents = store.entries()
    if ents:
        rows = []
        for m in ents:
            fps = "".join(f"<br><code class=fp>{e(f)}</code>" for f in m["fingerprints"])
            src = {"import": "imported", "proposal": "from a proposal"}.get(m.get("source"), "saved")
            who = f"{src}{' by ' + e(m['updated_by']) if m.get('updated_by') else ''}"
            rows.append(
                f"<tr><td data-label=Machine><b>{e(m['name'])}</b>"
                f"{'<br><small class=muted>' + e(m['note']) + '</small>' if m.get('note') else ''}</td>"
                f"<td data-label=Addresses>{e(', '.join(m['addresses']) or '-')}{fps}</td>"
                f"<td data-label=Saved><small class=muted>{who}</small></td>"
                f"<td><form method=post action='/policies/machines/remove' class=inline>{tok}"
                f"<input type=hidden name=name value='{e(m['name'])}'>"
                f"<button class='btn sm' aria-label='Remove {e(m['name'])}'>Remove</button></form></td></tr>")
        out.append("<table class=rules><thead><tr><th>Machine</th><th>Addresses and host keys</th><th>Saved</th>"
                   "<th></th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")
    else:
        out.append("<div class='card empty'>No machine names are saved.</div>")
    named = store.name_for(address=addr, fp=fp or None) if (addr or fp) else None
    cur = store.entry(named) if named else None
    out.append(
        f"<details class=card {'open' if addr or fp else ''}><summary>{'Name this machine' if addr or fp else 'Add or change a machine'}</summary>"
        f"<form method=post action='/policies/machines/save' class=mform>{tok}"
        f"<input type=hidden name=replace_from value='{e(cur['name'] if cur else '')}'>"
        f"<label for=mname>Name</label><input id=mname name=name maxlength=64 required value='{e(cur['name'] if cur else '')}' "
        "placeholder='frigate-server-v2' autocomplete=off spellcheck=false>"
        "<label for=maddr>Addresses <small class=muted>(IP addresses or host names, separated by commas or spaces)</small></label>"
        f"<input id=maddr name=addresses maxlength=4000 value='{e(', '.join((cur['addresses'] if cur else []) + ([addr] if addr and not cur else [])))}' "
        "placeholder='10.0.1.175, frigate.lan' autocomplete=off spellcheck=false>"
        "<label for=mfp>SSH host key fingerprints <small class=muted>(optional)</small></label>"
        f"<input id=mfp name=fingerprints maxlength=1000 value='{e(', '.join((cur['fingerprints'] if cur else []) + ([fp] if fp and not cur else [])))}' "
        "placeholder='SHA256:...' autocomplete=off spellcheck=false>"
        f"<label for=mnote>Note <small class=muted>(optional)</small></label><input id=mnote name=note maxlength=200 "
        f"value='{e(cur['note'] if cur and cur.get('note') else '')}'>"
        "<p><button class='btn approve'>Save</button></p></form></details>"
        "<details class=card><summary>Import a list (JSON)</summary>"
        f"<form method=post action='/policies/machines/import' class=mform>{tok}"
        "<p class=hint>A JSON list such as <code>[{\"name\": \"frigate-server-v2\", \"addresses\": [\"10.0.1.175\"]}]</code>. "
        "A new name is added; a listed one gets these addresses too. An address names one machine: it moves from "
        "any other.</p><textarea name=json rows=8 required spellcheck=false></textarea>"
        "<p><button class='btn approve'>Import</button></p></form></details>")
    return "".join(out)


def _servers_section(entries, csrf):
    """The Policies tab "Servers" table: names saved for SSH servers by host key (labels only)."""
    e = html.escape
    head = ("<h2>Servers</h2><p class=hint>Names for SSH servers, by host key. They are labels on approval cards "
            "and in history only: no rule, grant, pin or allowed server reads them. A key's own known hosts (its "
            "Policies page) stay the authority.</p>")
    if not entries:
        return head + "<div class='card empty'>No server names are saved.</div>"
    rows = []
    for fp, ent in entries:
        who = ("from known hosts" if ent["source"] == "known_hosts" else
               f"saved by {ent['confirmed_by'] or '?'}" + (f" on the {ent['channel']}" if ent.get("channel") else "")
               + (" " + localtime_mod.tag(ent["confirmed_at"], "d") if ent.get("confirmed_at") else ""))
        addrs = ", ".join(a["address"] + (" (seen by the broker)" if a["from"] == "observed" else "")
                          for a in ent["addresses"])
        names = "".join(
            f"<form method=post action='/policies/servers/remove' class=inline>"
            f"<input type=hidden name=csrf value='{e(csrf)}'><input type=hidden name=fp value='{e(fp)}'>"
            f"<input type=hidden name=server_name value='{e(n)}'><code>{e(n)}</code> "
            f"<button class='btn sm' aria-label='Remove the name {e(n)}'>Remove</button></form>"
            for n in ent["names"]) or "<span class=muted>(none)</span>"
        rep = f"<br><small class=muted>replaced by {e(ent['replaced_by'])}</small>" if ent.get("replaced_by") else ""
        rows.append(f"<tr><td data-label=Names>{names}</td><td data-label='Host key'><code>{e(fp)}</code>"
                    f"{' (' + e(ent['key_type']) + ')' if ent.get('key_type') else ''}{rep}</td>"
                    f"<td data-label=Addresses>{e(addrs) or '-'}</td><td data-label=Saved>{e(who)}</td></tr>")
    return (head + "<table class=rules><thead><tr><th>Names</th><th>Host key</th><th>Addresses</th><th>Saved</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


_SNAME_NOTES = {"saved": "<p>The server name was saved. It is a label for cards and history only.</p>",
                "unconfirmed": "<p>The server name was not saved: tick \"I compared the fingerprint\" to save it.</p>",
                "refused": "<p>The server name was not saved (not a valid host name, or no longer offered).</p>"}


def _server_name_choice(form):
    """The server-name fields of a decision form -> {"action", "name", "confirmed"} or None."""
    action = form.get("server_name_action", [""])[0]
    if action not in serverdir_mod.ACTIONS:
        return None
    return {"action": action, "name": form.get("server_name", [""])[0][:300],
            "confirmed": form.get("server_name_ok", [""])[0] == "1"}


def _decision_controls(broker, req):
    """The decision controls of a pending request (dashboard card and approval link page). Where the card offers more
    than approving once, it is settings first (How long, Covers: outlined chips, never buttons), then ONE
    primary action button whose label spells out what the settings make, and a secondary Deny (_action_card)."""
    if req.mode == "guidance":      # no Always, no timed grant, no approve-everything button
        return proposals_mod.actions_html(broker, req)
    if req.mode == "rules":         # per-entry ticks or a reviewed Apply all; no Always, no timed grant
        return rulesprop_mod.actions_html(broker, req)
    if req.mode == "credential":    # open the entry page, or deny; never an Approve button here
        return credreq_mod.card_actions_html(req)
    if req.mode == "plan":          # duration, Approve (second step for a high plan), Deny
        return plans_mod.card_actions_html(req)
    if req.mode == "session":       # shorten-only limits, then Once (the session) / timed / Always
        ws = req.spec.get("kind") == "ws"
        sp = req.spec
        limits = ("<div class=sesbox><small class=muted>You may shorten these; you cannot lengthen them.</small><br>"
                  f"<label>Minutes <input type=number name=session_ttl_min step=any min=0.5 "
                  f"max='{sp['ttl_s'] / 60:g}' value='{sp['ttl_s'] / 60:g}'></label>"
                  f"<label>{'Max frames' if ws else 'Max calls'} <input type=number name=session_max_calls step=1 "
                  f"min=1 max='{sp['max_calls']}' value='{sp['max_calls']}'></label></div>")
        return _action_card(broker, req, ("approve", "Approve session"), before=limits,
                            after="<p class=scope><small class=muted>A notification or quick app Approve opens it with "
                                  "the limits above. Revoke it any time on the Clients tab.</small></p>")
    if req.mode == "ws_message":    # Send once, timed, Always, or Deny
        return _action_card(broker, req, ("approve", "Send once"))
    if req.mode == "exec" and req.spec.get("probe") == "checking":
        return exec_mod.deny_only_html("The host key is still being checked.")
    if req.mode == "exec" and req.spec.get("host_state"):
        return exec_mod.host_actions_html(
            req.spec, broker._exec_remember_why(req),
            restricts=bool(((broker.cfg["secrets"].get(req.names[0]) or {}).get("ssh_hosts") or {}).get("allowed")))
    if req.mode == "exec":          # once, or a timed or Always approval pinned to this host's key and account
        return _action_card(broker, req, ("approve", "Approve once"), after=(
            "<p class=scope><small class=muted>A timed or Always approval on a remote command is pinned to the "
            "server's host key and the login account; a host whose key changed asks again.</small></p>"))
    if req.mode == "sudo":          # Approve once, or a root grant for this machine; never an Always
        return _action_card(broker, req, ("approve", "Approve once"), after=(
            "<p class=scope><small class=muted>Approve once runs only this command. A timed approval covers every "
            "root command from this machine until it expires, and nothing else; each one is still recorded in "
            "the audit log. No Always can cover a root command.</small></p>"))
    after = ""
    if req.mode == "env" and ((broker.grant_kinds(req)[0] and broker.grant_durations()) or broker.always_kinds(req)[0]):
        after = (f"<p class=scope><small class=muted>{credlinks_mod.links(req.names)}: a timed or Always approval on "
                 "a run-with-secret request releases the secret value to the requesting machine without asking."
                 "</small></p>")
    return _action_card(broker, req, ("approve", "Approve once"), after=after)


def _rule_scope(form):
    """Whom a standing approval made from a card applies to: 'client' (the default, also for a
    missing or unrecognised value) or, only when the approver chose it, 'any'."""
    return "any" if (form.get("rule_scope") or [""])[0] == "any" else "client"


def _session_limits(form, req):
    """The approver's shortened limits from a session card's form (None for any other request)."""
    if req is None or req.mode != "session":
        return None
    return sessions_mod.parse_limits(lambda k: (form.get(k) or [""])[0])


def _apply_set(form):
    """The entry indexes ticked on a guidance proposal form (fields apply_<index>)."""
    return {int(k[6:]) for k in form if k.startswith("apply_") and k[6:].isascii() and k[6:].isdigit() and len(k) <= 12}


def _proposal_opts(form):
    """A policy proposal's form choices: the reviewed Apply-all tick and the expiry (blank: as proposed)."""
    return {"all": form.get("apply_all", [""])[0] == "1", "expiry": form.get("rules_expiry", [""])[0][:8]}


def _fmt_minutes(m):
    return f"{m} min" if m < 60 or m % 60 else f"{m // 60} hr"


def _action_card(broker, req, once, before="", after=""):
    """Settings, then one action (docs/proposals/approval-options-inventory.md, the model of 2026-12-30).

    Settings are outlined chips in labelled rows, styled as settings and never as buttons: How long (Once, the timed
    durations, Always) and Covers (Up to <rating>, Everything on this credential: the kinds that How long offers).
    Then exactly ONE primary button shows, whose label spells out the result, and a secondary Deny. Every lasting
    choice is for the requesting client only.

    The chips are radios the server never reads: every reachable combination has its own submit button whose value
    carries all of it (approve_grant_<kind>_client_<minutes|always>, or the plain once value), and per-card CSS shows
    only the button for the checked chips, with no script. So the button pressed always names exactly what it makes.
    Everything is never a default pick, and its warning shows while it is picked. The default is the approver's last
    timed duration with Up to <rating> where that is offered, else Once. Deny sits on the left (CSS order), Approve on
    the right."""
    e = html.escape
    kinds, labels, confirm = broker.grant_texts(req)
    mins = broker.grant_durations() if kinds else []
    if not mins:
        kinds = []
    akinds, alabels, aconfirm = broker.grant_texts(req, always=True)
    always_off = None if akinds or req.mode == "sudo" else broker.always_kinds(req)[1]
    uid = "c" + re.sub(r"[^A-Za-z0-9_-]", "", str(req.id))[:40]
    if not kinds and not akinds:                    # nothing to set: Approve and a secondary Deny
        label = "Approve" if once[1] == "Approve once" else once[1]
        off = (f"<p class=scope><small class=muted>Always not offered: {e(always_off)}.</small></p>"
               if always_off else "")
        return (before + f"<div class=ggo><button class='btn approve go1' name=decision value={once[0]}>"
                f"{e(label)}</button><button class='btn deny2' name=decision value=deny>Deny</button></div>"
                + off + after)
    level = req.risk["level"] if req.risk and req.risk.get("level") in risk_mod.LEVELS else "high"
    one = len(req.names) == 1
    cred = "this credential" if one else "these credentials"     # a name shown on a page is a link, never in a label
    root = req.mode == "sudo"
    RISK = grants_mod.RISK_KIND
    default_kind = RISK if RISK in kinds and broker.quick_grant_ok(req) else None   # never Everything (quick_grant_ok)
    # design v2: the main action is "Allow for N min" (the approver's last duration, any channel) where a timed
    # approval is offered; Once stays the default where it is not (or only Everything is)
    pref = broker.grant_prefs.minutes(broker.cfg.get("allowed_user"), mins) if default_kind else None
    radios, dur, cov, notes, go, css = [], [], [], [], [], []
    P = f"#{uid}"

    def radio(cls, name, key, val, checked, aria):
        radios.append(f"<input type=radio class='{cls}' name={name} id={uid}-{key} value={val}"
                      f"{' checked' if checked else ''} aria-label='{e(aria)}'>")
        return f"{uid}-{key}"

    def chip(rid, cls, text):
        css.append(f"{P} #{rid}:checked~.seg [for={rid}]{{border-color:var(--accent);color:var(--accent);"
                   "background:var(--seltint);box-shadow:inset 0 0 0 1px var(--accent)}}"
                   f"{P} #{rid}:focus-visible~.seg [for={rid}]{{outline:2px solid var(--accent);outline-offset:2px}}")
        return f"<label class='chip set {cls}' for={rid}>{text}</label>"

    # How long: (radio key, the kinds offered for it)
    picks = [(f"d-{i}", kinds) for i in range(len(mins))] + ([("d-al", akinds)] if akinds else [])
    r = radio("gd gd-once", "g_dur", "d-once", "once", pref not in mins, "Once")
    dur.append(chip(r, "", "Once"))
    for i, m in enumerate(mins):
        r = radio(f"gd gd-t gd-{i}", "g_dur", f"d-{i}", m, m == pref, _fmt_minutes(m))
        dur.append(chip(r, "", _fmt_minutes(m)))
    if akinds:
        r = radio("gd gd-t gd-al", "g_dur", "d-al", "always", False, "Always")
        dur.append(chip(r, "", "Always"))
    elif always_off:
        tip = f"Always not offered: {always_off}."
        dur.append(f"<span class='chip off' tabindex=0 role=img data-tip='{e(tip)}' aria-label='{e(tip)}'>"
                   "Always</span>")
    # Covers: every kind some duration offers; a duration hides the chips (and buttons) it does not offer
    chip_text = {RISK: "Every root command" if root else f"Up to {e(level)}", "any": f"Everything on {cred}"}
    shown_kinds = [k for k in grants_mod.OFFERED_KINDS if k in kinds or k in akinds]
    for k in shown_kinds:
        r = radio(f"gk gk-{k}", "g_cov", f"k-{k}", k, k == default_kind, labels.get(k) or alabels.get(k))
        cov.append(chip(r, "loud" if k == "any" or root else "", chip_text[k]))
    for key, ks in picks:
        for k in shown_kinds:
            if k not in ks:
                css.append(f"{P} #{uid}-{key}:checked~.gcov [for={uid}-k-{k}]{{display:none}}"
                           f"{P} #{uid}-{key}:checked~#{uid}-k-{k}:checked~.ggo .gpick{{display:block}}")

    def button(gate, value, title, sub="", loud=False):
        cls = f"b{len(go)}"
        css.append(f"{P} {gate}~.ggo .{cls}{{display:flex}}")
        go.append(f"<button class='btn approve go {cls}{' loud' if loud else ''}' aria-label='{e(title)}"
                  f"{(': ' + e(sub)) if sub else ''}' name=decision value={value}><b>{e(title)}</b>"
                  + (f"<small>{e(sub)}</small>" if sub else "") + "</button>")

    button(f"#{uid}-d-once:checked", once[0], once[1])
    for i, m in enumerate(mins):
        for k in kinds:
            what = ("Approve every root command from this machine" if root else
                    "Allow" if k == RISK else "Approve everything")
            button(f"#{uid}-d-{i}:checked~#{uid}-k-{k}:checked", f"approve_grant_{k}_client_{m}",
                   f"{what} for {_fmt_minutes(m)}", labels[k], loud=k == "any" or root)
    for k in akinds:
        button(f"#{uid}-d-al:checked~#{uid}-k-{k}:checked", f"approve_grant_{k}_client_always",
               "Always allow" if k == RISK else "Always approve everything", alabels[k], loud=True)
    # rows and notes that apply only to some How long picks
    css.append(f"{P} .gd-t:checked~.gcov{{display:flex}}")
    warn = ""
    if "any" in kinds:
        hidden = (", including commands whose script the broker cannot read"     # review S2
                  if "cannot read" in confirm.get("any", "") else "")
        warn += (f"<p class='gwarn gwarn-any'>Approves every matching request from this machine without asking, "
                 f"whatever its risk rating{hidden}. What it changes stays after the grant ends.</p>")
        css.append(f"{P} .gd-t:not(.gd-al):checked~.gk-any:checked~.gwarn-any{{display:block}}")
    if root and kinds:
        warn = (f"<p class='gwarn gwarn-root'>Approves <b>every root command from {e(sudo_mod.machine_label(req))}"
                "</b> without asking until it expires, whatever the command. Each one is still recorded in the "
                "audit log, and what it changes stays after the grant ends.</p>")
        css.append(f"{P} .gd-t:checked~.gk-{RISK}:checked~.gwarn-root{{display:block}}")
    policies = (credlinks_mod.link(req.names[0], tab="policies", text="the credential's Policies page")
                if one else "the Policies page")
    for k in akinds:
        text = (aconfirm.get(k) or f"Always approve {alabels[k]}? Until you revoke it, nothing that matches asks "
                                   "again.")
        notes.append(f"<p class='gnote gn-al-{k}'>{e(text)} Revoke it any time on {policies}.</p>")
        css.append(f"{P} #{uid}-d-al:checked~#{uid}-k-{k}:checked~.gn-al-{k}{{display:block}}")
    if not default_kind:          # nothing is covered until a kind is picked
        css.append(f"{P} .gd-t:checked~.ggo .gpick{{display:block}}{P} .gk:checked~.ggo .gpick{{display:none}}")

    def row(cls, label, chips):
        return (f"<div class='seg {cls}' role=group aria-label='{label}'><span class=slbl>{label}</span>"
                f"{''.join(chips)}</div>") if chips else ""

    note = (f"<p class=scope><small class=muted>A timed or Always approval is for this machine only. Revoke any time "
            f"on {policies}.</small></p>")
    return (before + f"<div class=gcard id={uid}><style>{''.join(css)}</style>" + "".join(radios)
            + row("gdur", "How long", dur) + row("gcov", "Covers", cov) + warn + "".join(notes)
            + "<div class=ggo><p class=gpick>Pick what to cover.</p>" + "".join(go)
            + "<button class='btn deny2' name=decision value=deny>Deny</button></div>" + note + "</div>" + after)


def _exec_host_choice(decision):
    """The host-key choice a form button stands for: "remember" or "replace", else None."""
    return {"approve_remember": "remember", "approve_replace": "replace"}.get(decision)


def _parse_decision(decision):
    """Form value -> (decision, always, grant_minutes) or None when malformed."""
    if decision in ("approve", "deny"):
        return decision, False, None
    if decision == "approve_always" or decision in (f"approve_always_{w}" for w in WHO_TEXT):
        return "approve", True, None
    if decision == "approve_always_script" or decision in (f"approve_always_script_{w}" for w in WHO_TEXT):
        return "approve", "script", None
    picked = _grant_button(decision)      # approve_grant_<kind>_client_<minutes|always>: all of it is in the button
    if picked:
        return "approve", False, picked[2] if picked[2] != "always" else None
    if decision.startswith("approve_grant_any_"):       # option 4 from a page before the one-level picker
        decision = "approve_grant_" + decision[18:]
    if decision.startswith("approve_grant_") and decision[14:].isascii() and decision[14:].isdigit() and len(decision) < 22:
        return "approve", False, int(decision[14:])
    return None


def _grant_button(decision):
    """(kind, who, minutes or "always") for a current card's button, approve_grant_<kind>_client_<minutes|always>,
    else None. Every lasting choice is for this client only: any other `who` is not a button any card shows."""
    parts = decision.split("_")
    if len(parts) != 5 or parts[:2] != ["approve", "grant"]:
        return None
    kind, who, m = parts[2:]
    if kind not in aopts_mod.KINDS or who != "client":
        return None
    if m == "always":
        return kind, who, m
    if not (m.isascii() and m.isdigit() and 0 < len(m) <= 6):
        return None
    return kind, who, int(m)


def _always_kind(decision):
    """The Always kind a card's button makes (approve_grant_<kind>_client_always), else None."""
    picked = _grant_button(decision)
    return picked[0] if picked and picked[2] == "always" else None


def _grant_kind(decision, form):
    """The approval option a card's button stands for. A current card names it in the button's own value
    (approve_grant_<kind>_<who>_<minutes>), so the grant is exactly what the pressed button said. A page from before
    sent approve_grant_any_<minutes> (option 4) or approve_grant_<minutes> with a grant_kind radio; those kinds are
    no longer made: approve_grant_<minutes> maps to "exact", which decide_via refuses (400), so the press is refused
    and the request stays pending."""
    picked = _grant_button(decision)
    if picked:
        return picked[0]
    if decision.startswith("approve_grant_any_"):
        return "any"
    return "exact"


def _decision_scope(decision, form):
    """Whom the standing approval a decision makes applies to. A current card's button says it in its value
    (approve_grant_<kind>_<who>_<minutes>, approve_always_<who>, approve_always_script_<who>,
    approve_ssh_rule_<expiry>_<who>): the who chips never decide it. Only an older page's values read the form's
    rule_scope."""
    picked = _grant_button(decision)
    if picked:
        return picked[1]
    for w in WHO_TEXT:
        if decision in (f"approve_always_{w}", f"approve_always_script_{w}"):
            return w
        if decision.startswith("approve_ssh_rule_") and decision.endswith(f"_{w}"):
            return w
    return _rule_scope(form)


def _revoke_where(names):
    """Where a standing approval for these secrets is listed and revoked: the credential's Policies page for one
    secret, the Policies tab for several."""
    if len(names) == 1:
        return credlinks_mod.link(names[0], tab="policies", text="the credential's Policies page")
    return "<a href='/policies'>the Policies page</a>"


def _in_min(s):
    """'in 12 min' for a countdown (rounded up); 'in under a minute' near the end."""
    s = int(s or 0)
    return f"in {-(-s // 60)} min" if s >= 60 else "in under a minute"


def _utc(t):
    """A request detail's time: `<time>` markup (shown in the viewer's zone; UTC without JavaScript)."""
    return localtime_mod.tag(t, "dts") if t else ""


def _secs(a, b):
    if not a or not b or b < a:
        return ""
    d = b - a
    return f"{d:.1f}s" if d < 120 else f"{int(d // 60)}m {int(d % 60)}s"


def _hm_sec(s):
    if not isinstance(s, int) or isinstance(s, bool):
        return None
    return f"{s // 3600} h {(s % 3600) // 60} min" if s >= 3600 else f"{s // 60} min"


def _ev_val(v):
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, list):
        return ", ".join(str(x) for x in v)
    return str(v)


def _outcome_kind(outcome):
    """The history pill's colour: green approved, red denied (a human said no), grey for everything else, failed
    included (nobody decided it: the broker could not finish)."""
    return "ok" if outcome in ("approved", "auto-approved") else "bad" if outcome == "denied" else "plain"


def _detail_html(r, evs, retained=""):
    """Server-escaped detail of one finished request: the history row plus its
    audit events (whitelisted fields only; see history._EV_KEYS)."""
    e = html.escape

    def first(*names):
        return next((x for x in evs if x["event"] in names), None)

    def last(*names):
        return next((x for x in reversed(evs) if x["event"] in names), None)
    t0 = r["ts"]
    final, decided = last("approved", "denied", "expired", "failed"), first("decided")
    ran = last("http_executed", "stored", "ssh_signed") or last("secret_read")
    deliv, esc = first("delivered"), first("escalated")
    run = first("http_executed")
    outcome = r["outcome"]
    kind = _outcome_kind(outcome)
    label = outcome + (" (not collected)" if outcome in ("approved", "auto-approved")
                       and not r["delivered"] and r["mode"] != "store" else "")
    rows = []

    def add(k, v, raw=False):
        if v not in (None, "", []):
            rows.append(f"<dt>{e(k)}</dt><dd>{v if raw else e(str(v))}</dd>")
    add("Request id", f"<code>{e(r['id'])}</code>", True)
    add("Secrets", credlinks_mod.links(r["names"]), True)
    used = r.get("aliases_used")
    if used:
        add("Requested as", ", ".join(f"{a} (a former name of {c})" for a, c in sorted(used.items())))
    add("Mode", r["mode"])
    if r["mode"] == "http":
        add("Request", f"{r['method'] or ''} {r['url'] or ''}".strip()
            + (f" ({downloads_mod.MARK})" if r.get("download") else ""))
        if first("session_used"):
            add("Released by", f"http session {first('session_used').get('session')} (no prompt; "
                f"call {first('session_used').get('calls')} of {first('session_used').get('max_calls')})")
    elif r["mode"] == "env":
        add("Command", "<code>" + e(" ".join(r["argv"] or [])) + "</code>", True)
        if r.get("scripts"):
            # path, size and short hash only here; the text is in the retained request-details store
            add("Scripts", "<br>".join(
                f"<code>{e(str(x['path']))}</code> "
                f"({e(str(x['size']))} bytes, sha256 <code>{e(x['sha'])}</code>)" for x in r["scripts"]), True)
    elif r["mode"] == "store":
        add("Operation", f"{r['op'] or 'store'} credential")
        add("Vault item", r["item"])
        add("Field", r["field"])
        add("Key", r["key"])
        add("Allowed hosts", ", ".join(r["hosts"] or []))
        add("Hosts added", ", ".join(r.get("hosts_added") or []))
        add("Hosts removed", ", ".join(r.get("hosts_removed") or []))
        if r.get("tls_mode"):
            add("TLS", "stop pinning; verify the certificate chain" if r["tls_mode"] == "ca" else "change the pin")
            add("Pinned before", tlspin_mod.shows(r.get("pins_before") or []))
            add("Pinned after", tlspin_mod.shows(r.get("pins_after") or []))
        if (last("stored") or {}).get("value_bytes") is not None:
            add("Value size", f"{last('stored')['value_bytes']} bytes (never recorded)")
    elif r["mode"] == "sudo":
        req_ev = first("requested") or {}
        add("Operation", "run a command as root (approval only; nothing is released)")
        # the command comes from the row (history keeps a sanitised argv there, never from raw events)
        argv = r.get("argv") or []
        cmd = sudo_mod.display_text(argv) if argv else None
        if cmd and (req_ev.get("argc") or 0) > len(argv):
            cmd += f"  ... ({req_ev['argc']} words in all; this page keeps the first {len(argv)})"
        add("Command", cmd)
        add("Directory", req_ev.get("cwd"))
        add("Asked by local user", req_ev.get("invoker"))
    elif r["mode"] == "exec":
        # where, as whom, the command's words (or a script's size and hash) and the outcome as counts and a
        # fixed label; the script text and the output are in the retained request-details store, never here
        req_ev, fin = first("requested") or {}, last("exec_finished") or {}
        add("Operation", "run a command or script on a remote host over SSH")
        add("Host", r.get("exec_host"))
        chk = last("exec_host_checked") or {}
        if chk.get("host_state"):
            add("Host key", f"{chk['host_state']}: presented {chk.get('presented_fp')}"
                              + (f", pinned {chk['pinned_fp']}" if chk.get("pinned_fp") else "")
                              + (f", check failed: {chk['probe_label']}" if chk.get("probe_label") else ""))
        add("Account", req_ev.get("account"))
        add("Port", req_ev.get("port"))
        if r.get("script_digest"):
            add("Script", f"{e(str(req_ev.get('interpreter') or 'sh'))} script, {e(str(req_ev.get('script_len')))} bytes, "
                f"sha256 <code>{e(r['script_digest'])}</code>", True)
        else:
            words = " ".join(r.get("argv") or [])
            add("Command", "<code>" + e(exec_mod._shown(words)) + "</code>", True)
        add("Exit status", fin.get("exit_code"))
        add("Failure", fin.get("label"))
        add("Output", f"{fin['stdout_bytes']} bytes on stdout, {fin['stderr_bytes']} on stderr"
            f"{', cut at the cap' if fin.get('truncated') else ''}" if fin.get("stdout_bytes") is not None else None)
    elif r["mode"] == "credential":
        # kind, hosts, variable names and sizes only: the purpose text and the value are not retained
        req_ev, prov, st = first("requested") or {}, last("credential_provided") or {}, last("stored") or {}
        add("Operation", "replacement value for an existing credential (agent asked, a human supplied the value)"
            if req_ev.get("replace") else "credential request (agent asked, a human supplied the value)")
        add("Kind", None if req_ev.get("replace") else req_ev.get("cred_kind"))
        add("Variable", req_ev.get("var") if req_ev.get("replace") else None)
        add("Requested name", prov.get("requested_name") or (r["names"][0] if r["names"] else None))
        add("Stored as", ", ".join(r["names"]) if st else None)
        add("Purpose", f"not retained ({req_ev.get('purpose_length', '?')} characters, sha256 "
            f"<code>{e(str(req_ev.get('purpose_sha256') or ''))}</code>)", True)
        add("Suggested hosts", ", ".join(req_ev.get("hosts") or []))
        add("Allowed hosts", ", ".join(st.get("hosts") or []) if st else None)
        add("Variables", ", ".join(prov.get("var_names") or []))
        add("Edited by the human", ", ".join(prov.get("edited") or []) or ("none" if prov else None))
        if st.get("value_bytes") is not None:
            add("Value size", f"{st['value_bytes']} bytes (never recorded)")
    elif r["mode"] == "plan":
        # counts, hash prefixes and lengths only: the task, description and rule text are not retained
        rq, iss = first("requested") or {}, first("plan_issued") or {}
        add("Operation", "plan (an agent asked for a set of calls to be approved once)")
        add("Rules", rq.get("plan_rules"))
        add("Tier", rq.get("plan_tier"))
        add("Requested duration", _hm_sec(rq.get("requested_s")))
        add("Granted duration", _hm_sec(iss.get("granted_s")))
        add("Plan id", f"<code>{e(str(rq.get('plan_id') or ''))}</code>" if rq.get("plan_id") else None, True)
        add("Manifest", f"sha256 <code>{e(str(rq.get('manifest_hash') or '')[:8])}</code>", True)
        add("Task and description", f"not retained ({rq.get('task_length', '?')} and "
            f"{rq.get('description_length', '?')} characters)")
    elif r["mode"] == "session":
        # manifest and hash prefix only: the purpose text is not retained
        req_ev, opened = first("requested") or {}, first("session_opened") or first("ws_session_opened") or {}
        add("Operation", "WebSocket session (a time-boxed connection the broker holds and relays; frame contents are never logged)"
            if first("ws_session_opened") or first("ws_session_requested") else
            "http session (a time-boxed permission for specific hosts and methods)")
        add("Hosts", ", ".join(req_ev.get("hosts") or []))
        add("Methods", ", ".join(opened.get("methods") or []) or None)
        add("Time limit", f"{opened['ttl_s']} s from approval (fixed)" if opened.get("ttl_s") else None)
        add("Call cap", opened.get("max_calls") or opened.get("max_frames"))
        add("Session", opened.get("session"))
        add("Purpose", f"not retained ({req_ev.get('purpose_length', '?')} characters, sha256 "
            f"<code>{e(str(req_ev.get('purpose_sha256') or ''))}</code>)", True)
    elif r["mode"] == "guidance":
        # names, counts, lengths and hash prefixes only: the proposed text is not retained
        prop, res = first("guidance_proposed") or {}, last("guidance_proposal_result") or {}
        ens = prop.get("entry_names") or []
        lens, shas = prop.get("entry_lengths") or [], prop.get("entry_sha256") or []
        outc = {n: k for k in ("applied", "denied", "failed") for n in (res.get(k + "_names") or [])}
        fcls = dict(zip(res.get("failed_names") or [], res.get("failed_classes") or []))

        def _says(n):
            # the approver sees the class of a failure (never the vault's own words)
            if outc[n] == "failed":
                return "failed: " + proposals_mod.CLASS_LABEL.get(fcls.get(n), "other error")
            return "denied (not ticked)" if outc[n] == "denied" and r["outcome"] == "approved" else outc[n]
        add("Proposed entries", len(ens) or len(r["names"]))
        if res:
            add("Applied / denied / failed", f"{res.get('applied', 0)} / {res.get('denied', 0)} / "
                f"{res.get('failed', 0)}")
        add("Entries", "<br>".join(
            f"<code>{e(str(n))}</code>: "
            f"{e(str(lens[i])) if i < len(lens) else '?'} chars, sha256 "
            f"<code>{e(str(shas[i]) if i < len(shas) else '')}</code>"
            + (f", {e(_says(n))}" if n in outc else "") for i, n in enumerate(ens)), True)
        add("Proposal text", "not retained after the decision")
    elif r["mode"] == "rules":
        # labels and counts only: notes and guidance text are not retained
        prop, res = first("rules_proposed") or {}, last("rules_proposal_result") or {}
        add("Proposed", f"{prop.get('rule_count', '?')} rules, {prop.get('readonly_count', '?')} read-only "
            f"commands, {prop.get('guidance_count', '?')} guidance entries")
        if res:
            add("Applied / denied / failed", f"{res.get('applied', 0)} / {res.get('denied', 0)} / "
                f"{res.get('failed', 0)}")
            if res.get("rules_expiry"):
                add("Expiry chosen", f"at most {res['rules_expiry']} days")
        outc = {n: k for k in ("applied", "denied", "failed") for n in (res.get(k + "_names") or [])}
        # a failure shows its class in plain words (never the vault's own error text)
        fwhy = proposals_mod.reasons(res.get("failed_names") or [],
                                     dict(zip(res.get("failed_names") or [], res.get("failed_classes") or [])))
        add("Entries", "<br>".join(
            f"<code>{e(str(n))}</code>"
            + (f", {e('failed: ' + fwhy[n] if outc[n] == 'failed' else outc[n])}" if n in outc else "")
            for n in prop.get("entry_names") or []), True)
    else:
        if r.get("ssh_headline"):
            add("Connection", f"<strong>{e(r['ssh_headline'])}</strong>", True)
        add("Technical details" if r.get("ssh_headline") else "Signing", r.get("ssh_what"))
        add("Key fingerprint", (first("ssh_signed") or {}).get("ssh_fingerprint"))
        ev = first("requested") or {}
        for line in ev.get("host_lines") or []:
            k, sep, v = str(line).partition(": ")
            add(k if sep else "Server", v if sep else line)
    if r.get("client_name"):
        add("Client", f"{e(r['client_name'])} <small class=muted>({e(str(r.get('client_id') or ''))}"
            + (", the shared key, since removed" if r.get("client_id") == clients_mod.REMOVED_SHARED_ID else "")
            + ")</small>", True)
    add("Source (claimed by the client, unverified)", r["source"])
    add("Peer", r["peer"])
    if r["summary"]:
        add("Summary", f"<span class=sumtxt>{e(r['summary'])}</span> {_info_icon(r.get('summary_model'), r.get('summary_source'), r.get('summary_reason'), r.get('summary_rule'))}", True)
    if r["risk"]:
        reasons = "; ".join(r["risk_reasons"] or [])
        add("Risk", f"<span class='risk {e(r['risk'])}'><b>{e(r['risk'].upper())}</b></span> "
            + e(reasons) + (f" <small class=muted>(model verdict: {e(str(r['risk_model']))})</small>"
                            if r["risk_model"] else "")
            + (f" <small class=muted>(rated later: {e(r['late_rating'].upper())}; it did not change how the "
               "request was handled)</small>" if r.get("late_rating") else ""), True)
    add("Outcome", f"<span class='pill {kind}'>{e(label)}</span>"
        + (f" {e(r['error'])}" if r["error"] else ""), True)
    if r["via"] == "policy" and r.get("rule_id"):
        used = first("ssh_rule_used") or {}
        add("Decided by", "standing SSH rule (auto-approved): " + emailsafe_mod.text(
            f"{used.get('account') or '?'}@{used.get('rule_host') or sshrules_mod.short_fp(used.get('host_fp')) or '?'}"
            f", rule {str(r['rule_id'])[:16]}"), True)
    elif r["via"] == "policy" and r.get("rule_name"):
        which = "Policies rule" if r.get("decision_source") == "ui_rule" else "configuration rule"
        add("Decided by", f"{which} \"{e(str(r['rule_name']))}\" (auto-approved)", True)
    elif r["via"] == "policy" and r.get("plan_id"):
        left = r.get("plan_left_s")
        add("Decided by", f"plan {str(r['plan_id'])[:8]} (auto-approved)"
            + ((f", {_hm_sec(left)} left" if left >= 60 else ", under a minute left")
               if isinstance(left, int) else ""))
    elif r["via"] == "policy" and r.get("grant_id"):
        left = (final or {}).get("grant_left_s")
        used = first("grant_used") or {}
        add("Decided by", standing_mod.decided_by(used.get("kind") or "timed", used.get("grant_minutes"),
                                                  r.get("mode"), used.get("scope"),
                                                  used.get("grant_kind"))
            + " (auto-approved)"
            + ((f", {left // 60} min left when used" if left >= 60 else ", under a minute left when used")
               if isinstance(left, int) else "")
            + f", grant {str(r['grant_id'])[:8]}")
    elif r["via"] == "policy":
        am = (final or {}).get("auto_max")
        add("Decided by", "policy (auto-approved)" + (f", auto-approve limit: {am}" if am else ""))
    elif decided:
        who = decided.get("approver") or ""
        how = _CHANNEL_LABEL.get(decided.get("channel"), decided.get("channel") or "")
        add("Decided by", f"{who} via {how}" if who else how)
        if who.startswith("ha:"):
            add("Device", who[3:])
        add("Approver address", ", ".join(x for x in (decided.get("approver_peer"),
                                                      decided.get("approver_ip")) if x))
        add("Decision", (decided.get("decision") or "")
            + (" and always allow" if decided.get("always_requested") else "")
            + (" and always allow this host" if decided.get("ssh_rule_requested") else "")
            + (f" and approve for {decided['grant_minutes']} min"
               if decided.get("grant_minutes") else ""))
    elif outcome == "expired":
        add("Decided by", "nobody (expired unanswered)")
    elif r["approver"]:
        add("Decided by", r["approver"])
    if esc:
        add("Auto-approve", esc.get("reason"))
    add("Requested", _utc(t0), True)
    add("Decided", _utc((decided or final or {}).get("ts")), True)
    add("Released", _utc((ran or {}).get("ts")), True)
    add("Delivered to client", _utc((deliv or {}).get("ts")), True)
    add("Time to decision", _secs(t0, (decided or final or {}).get("ts")))
    if r["latency_ms"] is not None:
        add("Total until final", f"{r['latency_ms'] / 1000:.1f}s")
    if run:
        add("Upstream call took", f"{run['duration_ms'] / 1000:.2f}s" if run.get("duration_ms") is not None else "")
        add("Upstream HTTP status", run.get("upstream_status"))
        add("Response size", f"{run['response_bytes']} bytes" if run.get("response_bytes") is not None else "")
    tl = []
    for x in evs:
        extra = " ".join(f"{k}={_ev_val(v)}" for k, v in x.items() if k not in ("event", "ts", "time"))
        t = localtime_mod.tag(x.get("ts") or x.get("time"), "ts") or f"<time>{e((x.get('time') or '')[11:19])}</time>"
        dt = _secs(t0, x.get("ts"))
        tl.append(f"<li>{t}<b>{e(x['event'])}</b>"
                  + (f" <small class=muted>+{e(dt)}</small>" if dt and x.get("ts") != t0 else "")
                  + (f"<span class=ev>{e(extra)}</span>" if extra else "") + "</li>")
    return (f"<div class=dtitle><b>{credlinks_mod.links(r['names'])}</b>"
            f"<span class='pill {kind}'>{e(label)}</span></div>"
            f"<dl class=kv>{''.join(rows)}</dl>{retained}<h3>Timeline</h3><ol class=tl>{''.join(tl)}</ol>")


def _refuse_egress_marker(handler, broker, listener):
    """True (and the 403 sent) when the request carries the marker every outbound call of this broker
    carries: an agent's http call made through the broker reached one of the broker's own listeners.
    The real SSO proxy and real clients never send it."""
    if any(k.lower() == destguard.EGRESS_MARKER.lower() for k in handler.headers.keys()):
        broker.log("egress_marker_refused", listener=listener, peer=handler.client_address[0])
        handler.close_connection = True
        _json(handler, 403, {"error": "forbidden"})
        return True
    return False



def client_handler(broker):
    audit_view = audit_api.AuditApi(broker._audit._path, Broker.rate_map_make_room)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        @property
        def _ip(self):
            """Effective client address (logging and per-source limits only; never a trust input)."""
            memo = getattr(self, "_ip_memo", None)
            if memo is None:
                memo = self._ip_memo = broker.effective_addr(
                    self.client_address[0], ", ".join(self.headers.get_all("X-Forwarded-For") or []))
            return memo

        def parse_request(self):
            self._ip_memo = None
            if not super().parse_request() or _refuse_egress_marker(self, broker, "client"):
                return False
            raw = self.client_address[0]            # the REAL socket peer; X-Forwarded-For is never consulted here
            broker.peer_observed(raw, self._ip, self.command, self.path.split("?")[0])
            if not broker.client_peer_allowed(raw, self.command, self.path.split("?")[0]):
                broker.client_peer_refused(raw)
                self.close_connection = True
                _json(self, 403, {"error": "forbidden"})
                return False
            return True

        client = None           # who this request authenticated as: {"id", "name"}

        _AUTH_MSG = {"revoked": "this client has been revoked; run `asb enroll` to enroll it again",
                     "bad_key": "bad client key",
                     "disabled": "this client is disabled",
                     "clients_unavailable": "per-client credentials are unavailable: the broker's client "
                                            "list could not be read (ask the operator)"}

        def _authed(self):
            view, why = broker.client_auth(self.headers.get("X-Client-Key", ""),
                                           self._ip, self.command, self.path.split("?")[0],
                                           self.headers.get("User-Agent", ""))
            if view is None:
                _json(self, 403 if why == "disabled" else 401, {"error": self._AUTH_MSG.get(why, "bad client key")})
                return False
            self.client = view
            return True

        # -- enrollment: the ONLY unauthenticated client-API paths. They create or read nothing but
        # one pending enrollment (see clients.py); every body is bounded and every reply is a
        # fixed string.
        def _enroll_post(self):
            peer = self._ip
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                n = -1
            if n < 0 or n > clients_mod.BODY_LIMIT:
                self.close_connection = True
                return _json(self, 413 if n > 0 else 411, {"error": "invalid enrollment request"})
            if not broker.clients.rate_ok("enroll", peer, clients_mod.SUBMIT_MIN):
                self.close_connection = True
                if broker.clients.fail_should_log(peer)[0]:
                    broker.log("enroll_refused", peer=peer, status=429, reason="rate_limited")
                return _json(self, 429, {"error": "too many enrollment requests; try again later"},
                             {"Retry-After": "60"})
            try:
                body = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError):
                body = None
            code, out = broker.enroll_submit(body, peer)
            _json(self, code, out)

        def _enroll_get(self, path):
            peer = self._ip
            if not broker.clients.rate_ok("enrollpoll", peer, clients_mod.POLL_MIN):
                self.close_connection = True
                return _json(self, 429, {"error": "slow down"}, {"Retry-After": "10"})
            code, out = broker.enroll_poll(path[len("/v1/enroll/"):], peer)
            _json(self, code, out)

        def _ha_decide(self):
            """POST /v1/hooks/ha/decide, authenticated by the dedicated hook key
            only (no client key is accepted here, and the hook key is accepted
            nowhere else). Responses never carry request details."""
            hook = broker.ha_hook
            peer = self._ip
            if hook is None:
                return _json(self, 404, {"error": "not found"})
            auth = self.headers.get("Authorization", "")
            presented = auth[7:] if auth[:7].lower() == "bearer " else ""
            if not (presented and secrets.compare_digest(presented.encode(), hook["key"].encode())):
                self.close_connection = True
                if not broker.ha_unauth_ok(peer):       # shared bucket, no per-IP state
                    return _json(self, 429, {"ok": False})
                broker.log("auth_failed", peer=peer, method=self.command,
                           path="/v1/hooks/ha/decide")
                return _json(self, 403, {"ok": False})
            if not broker.ha_rate_ok(peer):
                self.close_connection = True
                return _json(self, 429, {"ok": False})
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = -1
            if n < 0 or n > 2048:
                self.close_connection = True
                return _json(self, 413 if n > 2048 else 400, {"ok": False})
            try:
                body = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError):
                body = None
            ok_id = lambda v, mx: isinstance(v, str) and re.fullmatch(  # noqa: E731
                r"[A-Za-z0-9_-]{1,%d}" % mx, v) is not None
            dev = body.get("device") if isinstance(body, dict) else None
            dev = None if dev == "" else dev        # templates send "" for "no device id"
            if (not isinstance(body, dict) or body.get("decision") not in ("grant", "approve", "deny")
                    or not ok_id(body.get("rid"), 64) or not ok_id(body.get("token"), 128)
                    or (dev is not None and not (isinstance(dev, str)
                                                 and notify_mod.DEVICE_RE.match(dev)))):
                return _json(self, 400, {"ok": False})
            if hook["allowed_devices"] and dev not in hook["allowed_devices"]:
                broker.log("ha_decide_refused", user=f"ha:{dev or 'unknown'}", peer=peer,
                           status=403, reason="device not allowed")
                return _json(self, 403, {"ok": False})
            grant = body["decision"] == "grant"     # the quick prompt's "Allow for N min" (Broker._notify_grant)
            code, _ = broker.decide_via("ha", body["rid"], "approve" if grant else body["decision"],
                                        f"ha:{dev or 'unknown'}", token=body["token"], peer=peer,
                                        notify_grant=grant)
            if code == 200:
                return _json(self, 200, {"ok": True, "decision": body["decision"]})
            return _json(self, code, {"ok": False})

        def _machines_propose(self):
            """An agent proposes machine names: they wait on the Policies page until the approver applies them. An
            agent never names a machine itself: a name shown beside an approval must be the approver's."""
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                n = -1
            if n < 0 or n > MACHINES_FORM_LIMIT:
                self.close_connection = True
                return _json(self, 400 if n < 0 else 413,
                             {"error": "bad request" if n < 0 else "machine list too large"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except (ValueError, UnicodeDecodeError):
                return _json(self, 400, {"error": "body is not JSON"})
            raw = body.get("machines") if isinstance(body, dict) else body
            entries, problems = machines_mod.parse_entries(raw)
            if not entries:
                return _json(self, 400, {"error": "no valid machines", "problems": problems[:20]})
            sid = broker.machines.stage(entries, self.client["name"],
                                        body.get("label") if isinstance(body, dict) else None)
            if sid is None:
                return _json(self, 429, {"error": "too many proposals are waiting; ask the approver to review them "
                                                  "on the Policies page"})
            return _json(self, 202, {"proposal": sid, "entries": len(entries), "problems": problems[:20],
                                     "status": "staged: the approver applies or discards it on the Policies page"})

        # -- read-only admin views (admin_api.py, adminsnap.py). Gates, in order: the listener's own peer and
        # egress-marker checks (parse_request), authentication, the admin limiter (every authenticated admin call,
        # role or not), the method (GET only; a write is never read), the role, then the view and its query.
        def _admin_refuse(self, reason, code, message):
            cid = self.client["id"]
            broker.clients.admin_note(cid, {"view": None, "rows": None, "reason": reason})
            ok, skipped = broker.clients.fail_should_log(f"admin:{reason}:{cid}")
            if ok:
                fields = {"client_id": cid, "client_name": self.client["name"], "peer": self._ip, "reason": reason}
                if skipped:
                    fields["suppressed"] = skipped
                broker.log("admin_read_refused", **fields)
            return _json(self, code, {"error": message, "code": "admin_" + reason},
                         {"Retry-After": "60"} if code == 429 else None)

        def _admin_write(self):
            self.close_connection = True        # set before anything else: a refused body is never read
            if not self._authed():
                return
            if not broker.admin_limiter.hit(self.client["id"]):
                return self._admin_refuse("rate", 429, "admin read rate limit: try again in a few minutes")
            return self._admin_refuse("method", 405, "the admin views are read-only (GET only)")

        def _admin_get(self, u):
            if not self._authed():
                return
            cid = self.client["id"]
            if not broker.admin_limiter.hit(cid):
                return self._admin_refuse("rate", 429, "admin read rate limit: try again in a few minutes")
            enabled = broker.clients.admin_read_ok(cid)
            try:
                if u.path == admin_api.PREFIX:
                    admin_api.parse(u.path, u.query)        # no query allowed, whatever the role
                    view, params = "index", {}
                    snap = {"enabled": enabled, "views": list(admin_api.VIEW_NAMES)}
                else:
                    if not enabled:
                        return self._admin_refuse("off", 403, "admin read is not enabled for this client (the "
                                                              "human turns it on on the Clients page)")
                    view, params = admin_api.parse(u.path, u.query)
                    snap = broker.admin_snapshot(view, params, self.client)
            except admin_api.Refused as e:
                return self._admin_refuse(e.reason, e.status, e.message)
            body = admin_api.project(view, snap)
            raw, truncated = admin_api.encode(body)
            rows = sum(len(v) for v in body.values() if isinstance(v, list))
            fields = {"view": view, "client_id": cid, "client_name": self.client["name"], "peer": self._ip,
                      "rows": rows, "truncated": truncated}
            if params.get("name"):
                fields["name"] = params["name"]
            broker.log("admin_read", **fields)
            broker.clients.admin_note(cid, {"view": view, "rows": rows, "reason": None})
            return _json(self, 200, None, raw=raw)

        def do_POST(self):
            if admin_api.is_admin_path(urllib.parse.urlsplit(self.path).path):
                return self._admin_write()
            if approver_mod.handle(self, broker, "POST", self.path):
                return
            if self.path.split("?")[0] == "/v1/hooks/ha/decide":
                return self._ha_decide()
            if self.path.split("?")[0] == "/v1/enroll":
                return self._enroll_post()
            if not self._authed():
                return
            if planflow.client_request(self, broker, "POST", self.path.split("?")[0]):
                return
            if self.path.split("?")[0] in ("/v1/ws/send", "/v1/ws/recv"):
                return self._ws_api(self.path.split("?")[0])
            if self.path.split("?")[0] == "/v1/machines/propose":
                return self._machines_propose()
            if self.path.split("?")[0] == "/v1/sudo/ticket":
                try:
                    return _json(self, 200, broker.sudo_ticket(self.client))
                except PermissionError as e:
                    return _json(self, 403, {"error": str(e)})
            if self.path != "/v1/requests":
                # the client API has one request endpoint plus the plan and ws endpoints; none takes a secret value
                return _json(self, 404, {"error": "not found"})
            try:
                n = int(self.headers.get("Content-Length", 0))
                if n > MAX_REQUEST_BYTES:
                    return _json(self, 413, {"error": "request too large"})
                body = json.loads(self.rfile.read(n))
                mode = body["mode"]
                if mode == "guidance":
                    if n > proposals_mod.BODY_CAP:
                        return _json(self, 413, {"error": "guidance proposal too large"})
                    names = proposals_mod.names_of(body.get("entries"))
                elif mode == "rules":
                    if n > rulesprop_mod.BODY_CAP:
                        return _json(self, 413, {"error": "rule proposal too large"})
                    names = []
                elif mode in ("session_close", "sudo"):
                    names = []
                else:
                    names = list(body["names"])
                if mode == "guidance":
                    spec = {"entries": body.get("entries")}
                elif mode == "rules":
                    # every field but the envelope goes to the validator, so a misspelt field is refused by name
                    spec = {"proposal": {k: v for k, v in body.items() if k not in ("mode", "source")}}
                elif mode == "http":
                    # a plan call keeps its method exactly as sent: the matcher requires uppercase
                    spec = {"method": str(body["method"]) if "plan" in body else str(body["method"]).upper(),
                            "url": str(body["url"]),
                            "headers": dict(body.get("headers") or {}), "body": body.get("body"),
                            "body_b64": body.get("body_b64")}
                    if "plan" in body:
                        spec["plan"] = body["plan"]
                    if body.get("session") is not None:
                        spec["session"] = body["session"]
                        spec["capture"] = body.get("capture")
                    elif body.get("capture") is not None:
                        raise ValueError("--capture needs --session")
                    if body.get("store_as") is not None:
                        if "plan" in body or body.get("session") is not None or body.get("download"):
                            raise ValueError("--store-as is a plain http call: not with --session, --plan or -o")
                        spec["store_as"] = body["store_as"]
                elif mode == "session":
                    spec = {k: body[k] for k in ("purpose", "hosts", "methods", "ttl_s", "max_calls", "kind", "url",
                                                 "max_frames") if k in body}
                    spec.setdefault("purpose", None)
                elif mode == "session_close":
                    state = broker.session_close(body.get("session"), self.client)
                    if state == "done":
                        return _json(self, 200, {"status": "closed"})
                    msg, code, http = broker._MISSING[state]
                    return _json(self, http, {"error": msg, "code": code})
                elif mode == "env":
                    spec = {"argv": [str(a) for a in body.get("argv") or []],
                            "scripts": body.get("scripts"), "cwd": body.get("cwd")}
                elif mode == "store":
                    spec = {"op": body.get("op"), "value": body.get("value"),
                            "field": body.get("field"), "item": body.get("item"),
                            "var": body.get("var"), "allowed_hosts": body.get("allowed_hosts"),
                            "add_hosts": body.get("add_hosts"), "remove_hosts": body.get("remove_hosts"),
                            "tls_pins": body.get("tls_pins"), "keep_old_pins": body.get("keep_old_pins"),
                            "tls_verify": body.get("tls_verify"),
                            "ssh": body.get("ssh") is True, "keys": body.get("keys")}
                elif mode == "credential":
                    if any(k in body for k in credreq_mod.FORBIDDEN_KEYS):
                        # the human types the value on the approval page; never accept one here
                        raise ValueError("a credential request never carries a value: the human enters "
                                         "it on the approval page")
                    spec = {"kind": body.get("kind"), "purpose": body.get("purpose"),
                            "hosts": body.get("hosts"), "var": body.get("var"),
                            "cred_mode": body.get("cred_mode"), "replace": body.get("replace"),
                            "ws": body.get("ws"), "ws_change": body.get("ws_change")}
                    if body.get("oauth2") is not None:      # the sign-in setup; secrets are refused in it
                        spec["oauth2"] = body["oauth2"]
                elif mode == "sudo":
                    if body.get("names"):
                        raise ValueError("a sudo request names no credential")
                    spec = {"argv": body.get("argv"), "cwd": body.get("cwd"), "user": body.get("user", "root"),
                            "invoker": body.get("invoker"), "ticket": body.get("ticket")}
                elif mode == "exec":
                    # only these fields: nothing else the agent sends can reach an ssh option or the broker's state
                    if set(body) - {"mode", "names", "source", "host", "user", "port", "command", "script", "timeout_s"}:
                        raise ValueError("unknown field in an exec request")
                    spec = {k: body[k] for k in ("host", "user", "port", "command", "script", "timeout_s") if k in body}
                elif mode == "ssh_sign":
                    spec = {"data_b64": body.get("data_b64"), "flags": body.get("flags", 0),
                            "binds": body.get("binds"), "claimed_dest": body.get("claimed_dest"),
                            "suggested_dest": body.get("suggested_dest"),
                            "bind_overflow": body.get("bind_overflow") is True}
                else:
                    raise ValueError("bad mode")
                if "download" in body:     # `asb http -o FILE`: exactly true, and only on an http request
                    if mode != "http" or body["download"] is not True:
                        raise ValueError("download must be true, and only on an http request")
                    spec["download"] = True
                if mode != "env" and body.get("scripts") is not None:
                    raise ValueError("scripts are only allowed for env requests")
                req = broker.create(mode, names, spec, str(body.get("source", self._ip))[:80],
                                    peer=self._ip, client=self.client, socket_peer=self.client_address[0])
            except sessions_mod.SessionError as e:
                return _json(self, e.http, {"error": str(e), "code": e.code})
            except RecursionError:                      # a absurdly nested body: a fixed answer, no traceback
                return _json(self, 400, {"error": "bad request"})
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
                if not str(e) or not isinstance(e, ValueError) or isinstance(e, json.JSONDecodeError):
                    broker.log("bad_request", peer=self._ip, error=httpcheck.clip(e),
                               client_id=self.client["id"], client_name=self.client["name"])
                return _json(self, 400, {"error": httpcheck.clip(e)})
            except planflow.PlanRefused as e:
                return _json(self, e.code, e.body, e.headers)
            except PermissionError as e:
                return _json(self, 403, {"error": httpcheck.clip(e)})
            # a request policy approved is "approved" at once (its release runs on its own thread; see
            # Broker._release_by_policy): the client then collects the result with its poll
            st = "approved" if req.auto and req.status == "deciding" else req.status
            if st == "pending" and req.mode == "exec" and req.spec.get("probe") == "checking":
                st = "checking"         # the server is being checked; nobody has been asked yet
            _json(self, 202, broker.with_client_version({"id": req.id, "status": st, "error": req.error,
                                                         "expires_in": int(req.expires - time.time())}))

        def _ws_api(self, path):
            """WebSocket session relay: /v1/ws/send {session, text}, /v1/ws/recv {session, wait, max}. The
            session is looked up for THIS client only; every refusal is the session machinery's fixed text."""
            try:
                n = int(self.headers.get("Content-Length", 0))
                if n < 0 or n > ws_mod.MAX_API_BODY:
                    self.close_connection = True
                    return _json(self, 413, {"error": "request too large"})
                body = json.loads(self.rfile.read(n))
                if not isinstance(body, dict):
                    raise ValueError("bad request")
                if path == "/v1/ws/send":
                    out = broker.ws_send(body.get("session"), body.get("text"), self.client, peer=self._ip)
                    if out.get("status") == "pending":      # held for a human: wait on /v1/requests/<id> like any request
                        return _json(self, 202, out)
                else:
                    wait, mx = body.get("wait", 0), body.get("max", ws_mod.RECV_MAX_FRAMES)
                    if isinstance(wait, int) and not isinstance(wait, bool):
                        wait = max(-1, min(wait, 1000))      # (a huge integer must not reach float())
                    if (isinstance(wait, bool) or isinstance(mx, bool) or not isinstance(wait, (int, float))
                            or not isinstance(mx, int) or wait != wait):
                        raise ValueError("wait is a number of seconds and max a whole number")
                    out = broker.ws_recv(body.get("session"), self.client, wait, mx)
            except sessions_mod.SessionError as e:
                return _json(self, e.http, {"error": str(e), "code": e.code})
            except (ValueError, KeyError, TypeError, UnicodeError, ArithmeticError, RecursionError, json.JSONDecodeError):
                return _json(self, 400, {"error": "bad request"})     # fixed: the agent's text is never echoed
            except PermissionError as e:
                return _json(self, 403, {"error": httpcheck.clip(e)})
            _json(self, 200, out)

        def _no_write(self):
            if admin_api.is_admin_path(urllib.parse.urlsplit(self.path).path):
                return self._admin_write()
            if approver_mod.handle(self, broker, self.command, self.path):
                return
            if self._authed():
                _json(self, 405, {"error": "method not allowed"})

        do_PUT = do_PATCH = do_DELETE = _no_write

        def do_GET(self):
            if approver_mod.handle(self, broker, "GET", self.path):
                return
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/healthz" and broker._is_self_peer(self.client_address[0]):
                ok = broker.healthy()   # a lock every request needs has been stuck: say so to the healthcheck
                raw = b"ok" if ok else b"stuck"     # no information: for a container healthcheck on loopback
                self.send_response(200 if ok else 503)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                return self.wfile.write(raw)
            if u.path.startswith("/v1/enroll/"):
                return self._enroll_get(u.path)
            if admin_api.is_admin_path(u.path):
                return self._admin_get(u)
            if not self._authed():
                return
            if u.path == "/v1/status":
                return _json(self, 200, broker.with_client_version(broker.status()))
            if planflow.client_request(self, broker, "GET", u.path):
                return
            if u.path in ("/v1/audit", "/v1/audit/verify"):
                code, body, hdrs = audit_view.handle(
                    u.path, u.query, self.client["id"], self.client["id"])
                return _json(self, code, body, hdrs)
            if u.path.startswith("/v1/sessions/"):
                state, info = broker.session_status(u.path[len("/v1/sessions/"):][:64], self.client)
                if info is None:
                    msg, code, http = broker._MISSING[state]
                    return _json(self, http, {"error": msg, "code": code})
                return _json(self, 200, info)
            if u.path == "/v1/machines":
                # names only label addresses; an agent may read them (it can see them on the cards anyway)
                return _json(self, 200, {"machines": broker.machines.entries(),
                                         "proposals": len(broker.machines.staged())})
            if u.path == "/v1/secrets":
                q = urllib.parse.parse_qs(u.query)
                host = q.get("host", [None])[0]
                if q.get("url"):
                    host = urllib.parse.urlsplit(q["url"][0]).hostname
                found = broker.available(host)
                broker.log("discovery", peer=self._ip, host=host,
                           found=[f["name"] for f in found], client_id=self.client["id"],
                           client_name=self.client["name"])
                return _json(self, 200, broker.with_client_version({"host": host, "secrets": found}))
            if not u.path.startswith("/v1/requests/"):
                return _json(self, 404, {"error": "not found"})
            parts = u.path[len("/v1/requests/"):].split("/")
            if len(parts) == 2 and parts[1] == "body":      # a download: redeem the ticket, relay the body
                return broker.serve_download(self, parts[0], self.client, self.headers.get("X-Asb-Ticket"))
            q = urllib.parse.parse_qs(u.query)
            timeout = min(float(q.get("wait", ["25"])[0]), 30)
            req = broker.wait(u.path.rsplit("/", 1)[1], timeout)
            if req is None or req.client["id"] != self.client["id"]:
                # another client's request id is as unknown to this client as a made-up one
                return _json(self, 404, {"error": "unknown request"})
            _json(self, 200, broker.take_result(req, self._ip))

    return H


def approval_handler(broker):
    cfg = broker.cfg

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        @property
        def _ip(self):
            """Effective client address (logging and per-source limits only; never a trust input)."""
            memo = getattr(self, "_ip_memo", None)
            if memo is None:
                memo = self._ip_memo = broker.effective_addr(
                    self.client_address[0], ", ".join(self.headers.get_all("X-Forwarded-For") or []),
                    broker._approval_proxies)
            return memo

        def parse_request(self):
            self._ip_memo = None
            self._set_cookie = None
            self._who = None
            self._nonce_memo = {}
            if not super().parse_request() or _refuse_egress_marker(self, broker, "approval"):
                return False
            if (broker._secret_required and not broker._proxy_secret) or (
                    broker._proxy_secret and not broker.proxy_secret_ok(self.headers)):
                broker.log("approval_forbidden", reason="proxy secret missing, wrong or unusable",
                           peer=self._ip, method=self.command)
                self.close_connection = True
                _page(self, 403, "<h1>Forbidden</h1>", nav=False)
                return False
            return True

        def _origin_strict(self):
            """For the JSON endpoints a browser calls itself: an Origin header is REQUIRED (a browser
            sends one on every same-origin POST) and must be ours, whatever else the request carries."""
            if not self.headers.get("Origin") and not broker.dest_guard.allow_loopback:
                return False        # unconditional: the proxy secret does not excuse it (only the test switch relaxes it)
            return self._same_origin()

        @property
        def yolo_banner(self):
            """The YOLO mode banner for this page ("" when it is off or nobody is signed in)."""
            st = broker.yolo_state()
            if st is None or not self._who:
                return ""
            return yolo_mod.banner_html(st, self._tok(self._who), time.time())

        @property
        def presence_page_cfg(self):
            pc = broker.presence_cfg
            return {"every": 10000, "focus": pc["require_focus"]} if pc["enabled"] else None

        def _fwd(self):
            """Client IP for the log: the walked X-Forwarded-For address when the socket peer is one of
            `approval_trusted_proxies`, otherwise the socket peer itself (a header from anyone else is ignored)."""
            return self._ip

        def _user(self):
            if not broker.peer_trusted(self.client_address[0]):
                broker.log("approval_forbidden", reason="peer is not a trusted proxy",
                           peer=self._ip, client_ip=self._fwd(), method=self.command)
                _page(self, 403, "<h1>Forbidden</h1>", nav=False)
                return None
            user = self.headers.get(cfg.get("identity_header", "X-authentik-username"), "")
            if user != cfg["allowed_user"]:
                broker.log("approval_forbidden", claimed_user=user[:80], peer=self._ip,
                           client_ip=self._fwd(), method=self.command)
                _page(self, 403, "<h1>Forbidden</h1>", nav=False)
                return None
            self._who = user
            return user

        def _same_origin(self):
            """Browsers always send these on a POST; a cross-site form cannot forge
            them. Non-browser clients that send neither are still held to the
            per-user token."""
            if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
                return False
            origin = self.headers.get("Origin")
            if origin and origin != "null":
                return origin_allowed(origin, cfg.get("approve_base_url", ""),
                                      cfg.get("approve_extra_origins"))
            return origin is None

        def end_headers(self):
            c = getattr(self, "_set_cookie", None)
            if c:
                self.send_header("Set-Cookie", c)
            super().end_headers()

        def _cookie_raw(self):
            raw = ""
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == broker.CSRF_COOKIE:
                    raw = v
            return raw

        def _csrf_nonce(self, user):
            """The per-browser nonce of this request's CSRF cookie. The first page a browser loads
            mints it (HttpOnly, SameSite=Strict, bound to the user); later pages reuse it."""
            if user in self._nonce_memo:
                return self._nonce_memo[user]
            n = broker.csrf_cookie_nonce(user, self._cookie_raw())
            if n is None and not broker.dest_guard.allow_loopback:
                cookie, n = broker.csrf_cookie_new(user)
                via_tls = (str(cfg.get("approve_base_url", "")).startswith("https://")
                           or (self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"
                               and broker.peer_trusted(self.client_address[0])))
                secure = "; Secure" if via_tls else ""
                self._set_cookie = f"{broker.CSRF_COOKIE}={cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age={broker.CSRF_COOKIE_LIFETIME_S}{secure}"
            elif n is None:
                n = broker.TEST_NONCE       # test harness only (Python API flag): no cookie jar
            self._nonce_memo[user] = n
            return n

        def _tok(self, user):
            return broker.csrf_token(user, self._csrf_nonce(user))

        def _csrf_ok(self, user, token):
            """Double submit: the form token is derived from the user AND the cookie nonce, so a token
            read out of a page body is useless without the HttpOnly cookie that goes with it."""
            n = broker.csrf_cookie_nonce(user, self._cookie_raw())
            if n is None and broker.dest_guard.allow_loopback:
                n = broker.TEST_NONCE
            return (n is not None and self._same_origin()
                    and hmac.compare_digest(token or "", broker.csrf_token(user, n)))

        def _dashboard(self, user, fragment=False, note="", q=None):
            notes = {"approved": "Approved. Releasing now.", "denied": "Denied.",
                     "gapplied": "Applying the selected guidance in the background (writes are spaced "
                                 "and retried if the vault is busy). Entries you did not tick were denied.",
                     "gretry": "Retrying the failed entries in the background.",
                     "gbusy": "A retry for that proposal is already running.",
                     "gstale": "Nothing to retry: the failed entries are gone (they are kept in memory "
                               "for one proposal lifetime and lost on a broker restart).",
                     "always": "Approved, and always approved from now on, as the card said. Revoke it on the "
                               "credential's Policies page.",
                     "grant": "Approved, and further requests are approved for a while.",
                     "sshrule": "Approved, and this key is always approved for that account on that server.",
                     "norule": "No standing rule was created; the request is still waiting.",
                     "revoked": "Grant revoked.",
                     "planok": "Plan approved. The client can make exactly the listed calls until the deadline.",
                     "stale": "That request was already handled or has expired.",
                     "enrolled": "Client enrolled. It starts with no rules of its own.",
                     "enrolldeny": "Enrollment denied.",
                     "enrollname": "That name is taken or not allowed; choose another name and approve again.",
                     "enrollsave": "Could not save the client list, so nothing was enrolled.",
                     "push_removed": "Device removed.",
                     "push_test_ok": "Test push sent. It should arrive even with the browser closed.",
                     "push_failed": "The test push was not delivered to any device.",
                     "bad": "That request could not be processed."}
            reqs = broker.pending()
            token = self._tok(user)
            cards = []
            enrolls = broker.clients.pending()
            now = time.time()
            for e in enrolls:       # a new client waits above the requests: a human-only decision
                cards.append(clients_mod.enroll_card_html(e, token, now, broker.clients.name_in_use(e["name"])))
            for r in reqs:
                what, rnote = _describe(r)
                cards.append(
                    f"<article class=req data-id='{html.escape(r.id)}'>"
                    f"<div class=reqhead><h2>"
                    f"{'Guidance proposal' if r.mode == 'guidance' else 'Plan: ' + credlinks_mod.links(r.names, tab='policies') if r.mode == 'plan' else credlinks_mod.links(r.names)}</h2>"
                    f"<time data-exp='{int(r.expires)}'>expires in "
                    f"{max(0, int(r.expires - time.time()))}s</time></div>{aliases_mod.note_html(r.aliases_used)}"
                    f"{_facts_html(r)}"
                    + _advanced_html(f"{_risk_html(r)}"
                                     f"<div class=box>{clients_mod.from_html(r)}<br>{what}</div>"
                                     f"{details_mod.html(broker.details_view(r))}"
                                     f"<p><small>{rnote}</small></p>") +
                    f"<form method=post action='{'/plans/decide' if r.mode == 'plan' else '/decide'}' class=decide>"
                    f"<input type=hidden name=id value='{html.escape(r.id)}'>"
                    f"<input type=hidden name=csrf value='{token}'>"
                    f"{_approve_actions(broker, r)}</form></article>")
            # the card must refresh when its assessment arrives, not only when requests come and go
            version = hashlib.sha256(
                "|".join([f"{r.id}:{1 if r.risk else 0}:{r.late_seq}:{1 if r.summary_pending else 0}" for r in reqs]
                         + [f"enroll:{e['id']}" for e in enrolls]).encode()).hexdigest()[:16]
            inner = ("".join(cards) if cards else
                     "<div class='card empty'>Nothing is waiting for approval.</div>")
            attn = len(reqs) + len(enrolls)       # same number every other tab shows (Broker.attention)
            block = f"<div id=cards class=cards data-version='{version}' data-attention='{attn}'>{inner}</div>"
            pend_ids = broker.open_ids()
            a = self._hist_args(q or {})
            if fragment:
                return _page(self, 200, block + self._hist_list(a, pend_ids), nav=False)
            recent = self._recent_history(a, pend_ids)
            msg = notes.get(note, "")
            n_ent = ((q or {}).get("n") or [""])[0]
            if note == "gapplied" and n_ent.isascii() and n_ent.isdigit() and len(n_ent) < 4:
                msg = f"Applying {n_ent} entr{'y' if n_ent == '1' else 'ies'}... " + msg
            sname = ((q or {}).get("sname") or [""])[0]
            if sname in _SNAME_NOTES and msg:
                msg += " " + {"saved": "The server name was saved (a label only).",
                              "unconfirmed": "The server name was not saved: tick \"I compared the fingerprint\".",
                              "refused": "The server name was not saved."}[sname]
            _page(self, 200,
                  f"<div id=flash class=flash{'' if msg else ' hidden'}>{html.escape(msg)}</div>"
                  "<div id=offline class='flash offline' hidden>Cannot reach the broker. "
                  "Retrying; reload this page if it does not recover.</div><h3 style='margin-top:0'>Waiting for you</h3>"
                  + block + self._delivery_html() + recent + self._detail_dialog(), script=_DASH_JS, tab="requests",
                  badge=attn, user=user)

        def _delivery_html(self):
            lines = _delivery_lines(broker)
            if not lines:
                return ""
            return ("<p id=delivery class=cnote><small class=muted>"
                    + "<br>".join(lines) + "</small></p>")

        def _hist_args(self, q):
            """History list state from a query string: view=all turns on the search
            box, filters and paging; without it the list is the last few rows."""
            def arg(k):
                return (q.get(k) or [""])[0][:60]
            a = {"all": arg("view") == "all", "q": arg("q").strip(), "outcome": "", "secret": "",
                 "mode": "", "unasked": ""}
            if a["all"]:
                a["unasked"] = "1" if arg("unasked") == "1" else ""
                if arg("outcome") in OUTCOMES + ("unknown",) and arg("outcome") != "pending":
                    a["outcome"] = arg("outcome")
                a["secret"] = arg("secret")
                if arg("mode") in ("http", "env", "store", "ssh_sign", "guidance", "rules", "credential", "plan", "session", "sudo",
                                   "exec", "ws_message"):
                    a["mode"] = arg("mode")
            try:
                n = int(arg("limit") or HIST_PAGE)
            except ValueError:
                n = HIST_PAGE
            a["limit"] = min(max(n, HIST_PAGE), HIST_MAX) if a["all"] else HIST_RECENT
            return a

        def _hist_list(self, a, pend_ids):
            """The `#hlist` block: rows, then the footer. The same markup for the
            first view, filtered views, "show more" and the live poll."""
            rows = [r for r in broker.history.rows(
                pend_ids, a["outcome"] or None, a["secret"] or None, a["mode"] or None,
                a["q"] or None, unasked=a.get("unasked") == "1") if r["outcome"] != "pending"]
            total, rows = len(rows), rows[:a["limit"]]
            items = []
            for r in rows:
                what = approver_history_mod.what(r)
                kind = _outcome_kind(r["outcome"])
                when = localtime_mod.tag(r["time"], "auto") or html.escape(r["time"])
                items.append(
                    f"<li><button type=button class=hrow data-id='{html.escape(r['id'])}' "
                    f"aria-haspopup=dialog><span class=what><b>{html.escape(', '.join(r['names']))}</b>"
                    f"<small>{html.escape(what[:120])}</small></span>"
                    f"<span class='pill {kind}'>{html.escape(r['outcome'])}</span>"
                    f"<span class=when>{when}</span>"
                    "</button></li>")
            if items:
                body = "".join(items)
            else:
                body = ("<li class='muted empty'>No requests match.</li>" if a["all"] or a["q"] else
                        "<li class='muted empty'>No requests yet.</li>")
            if a["all"]:
                qs = urllib.parse.urlencode(
                    [("view", "all")] + [(k, a[k]) for k in ("q", "outcome", "secret", "mode", "unasked") if a[k]])
                foot = ""
                if total > len(rows):
                    foot += (f"<a class=more-link data-hact=more href='/?{html.escape(qs)}"
                             f"&amp;limit={a['limit'] + HIST_PAGE}'>Show more "
                             f"({total - len(rows)} older)</a>")
                foot += "<a class=more-link data-hact=less href='/'>Show recent only</a>"
                foot += f"<span class=muted>{total} request{'' if total == 1 else 's'}</span>"
            else:
                foot = ("<a class=more-link data-hact=all href='/?view=all'>"
                        "Search and filter all history</a>")
            return (f"<div id=hlist data-all={'1' if a['all'] else '0'} data-limit={a['limit']}>"
                    f"<ul class=hist>{body}</ul><div class=hfoot>{foot}</div></div>")

        def _recent_history(self, a, pend_ids):
            def opt(vals, cur, label):
                o = "".join(f"<option value='{html.escape(v)}'{' selected' if v == cur else ''}>"
                            f"{html.escape(v)}</option>" for v in vals)
                return f"<option value=''>{label}</option>{o}"
            outcomes = tuple(o for o in OUTCOMES if o != "pending") + ("unknown",)
            form = (f"<form id=hform class=hfilters method=get action='/'{'' if a['all'] else ' hidden'}>"
                    "<input type=hidden name=view value=all>"
                    f"<input type=search name=q value='{html.escape(a['q'])}' maxlength=60 "
                    "placeholder='Search secret, URL, source, id' aria-label='Search history'>"
                    f"<select name=outcome aria-label=Outcome>{opt(outcomes, a['outcome'], 'any outcome')}</select>"
                    f"<select name=secret aria-label=Secret>"
                    f"{opt(broker.history.secrets_seen(), a['secret'], 'any secret')}</select>"
                    f"<select name=mode aria-label=Mode>"
                    f"{opt(('http', 'env', 'store', 'ssh_sign', 'guidance', 'credential', 'plan', 'exec'), a['mode'], 'any mode')}</select>"
                    "<label class=hunasked><input type=checkbox name=unasked value=1"
                    f"{' checked' if a.get('unasked') else ''}> show requests that never reached you</label>"
                    "<noscript><button>Filter</button></noscript></form>")
            return ("<section id=recent><h3>History</h3><div class='card flush'>"
                    f"{form}{self._hist_list(a, pend_ids)}</div></section>")

        def _detail_dialog(self):
            return ("<dialog id=hdlg class=dlg aria-labelledby=hdt><div class=dhead>"
                    "<h2 id=hdt>Request details</h2>"
                    "<button type=button id=hclose class='btn sm'>Close</button></div>"
                    "<div id=hbody class=dbody></div></dialog>")

        def _request_detail(self, user, rid, fragment):
            """GET /request/<id>: everything the audit log holds about one finished
            request, as server-escaped HTML. Pending requests are refused (they
            have cards); an unknown or malformed id is a plain 404."""
            pend_ids = broker.open_ids()
            row, evs = broker.history.detail(rid, pend_ids)
            if row is None or rid in pend_ids or row["outcome"] == "pending":
                code = 404 if row is None else 409
                msg = "Request not found." if row is None else "That request is still waiting."
                if fragment:
                    return self._fragment(code, f"<p class=muted>{msg}</p>")
                return _page(self, code, f"<h1>{msg}</h1>", tab="requests",
                             badge=broker.attention(), user=user)
            broker.log("request_detail_viewed", peer=self._ip,
                       client_ip=self._fwd(), request_id=rid)
            body = _detail_html(row, evs, self._retained_html(row) + self._retry_html(row, user))
            if fragment:
                return self._fragment(200, body)
            _page(self, 200, "<h1>Request</h1><div class=card>" + body + "</div>",
                  tab="requests", badge=broker.attention(), user=user)

        def _retry_html(self, row, user):
            """For a settled guidance proposal with failed entries whose text is still held:
            the Retry button (a POST form, CSRF token, approver pages only)."""
            n = broker.retry_count(row["id"]) if row["mode"] == "guidance" else 0
            if not n:
                return ""
            return ("<form method=post action='/request/retry' class=retry>"
                    f"<input type=hidden name=id value='{html.escape(row['id'])}'>"
                    f"<input type=hidden name=csrf value='{self._tok(user)}'>"
                    f"<button class='btn approve' type=submit>Retry failed ({n})</button> "
                    "<small class=muted>Applies only the entries that failed, the same way.</small></form>")

        def _retained_html(self, row):
            """Request details kept for a finished request (headers/body for http, script
            text for env), or a short note when they are gone. Read by the approver pages only."""
            if broker.details is None or not (row["mode"] in ("http", "exec", "sudo")
                                              or (row["mode"] == "env" and row["scripts"])):
                return ""
            days = broker.details_cfg["retention_days"]
            rec, state = broker.details.get(row["id"])
            if state == "missing" and time.time() > row["ts"] + days * 86400:
                state = "expired"
            if state == "ok":
                try:
                    return (details_mod.html(rec) if row["mode"] == "http" else
                            exec_mod.retained_html(rec.get("exec")) if row["mode"] == "exec"
                            else sudo_mod.retained_html(rec.get("sudo")) if row["mode"] == "sudo"
                            else scripts_mod.card_html(rec.get("scripts")))
                except Exception:  # noqa: BLE001 -- a malformed record is just "not available"
                    state = "error"
            msg = (f"Details are kept for {days} day{'' if days == 1 else 's'} and have expired."
                   if state == "expired" else "Request details are not available for this request.")
            return f"<p class=muted><small>{html.escape(msg)}</small></p>"

        def _credential_page(self, req, user, status=200, values=None, errors=()):
            """The credential entry page. Served only to the authenticated approver. The secret
            fields are never filled in, so an error re-render cannot echo the value."""
            if req.spec.get("kind") == "oauth2":
                body = oauth2login_mod.request_form_html(req, self._tok(user), oauth2login_mod.redirect_uri(cfg),
                                                         errors, (values or {}).get("client_id"))
            else:
                body = credreq_mod.form_html(req, self._tok(user), values, errors)
            _page(self, status, body, tab="requests", script=peek_mod.JS, badge=broker.attention(), user=user)

        def _oauth2_go(self, user, url):
            """After Continue to sign-in: one link to the provider (its authorization URL)."""
            host = urllib.parse.urlsplit(url).hostname or ""
            _page(self, 200, oauth2login_mod.go_html(url, host, oauth2login_mod.redirect_uri(cfg)), tab="requests",
                  badge=broker.attention(), user=user)

        def _oauth2_callback(self, user, query):
            """GET /oauth2/callback: the provider sent the human back with a code (or an error)."""
            code, outcome, name = broker.oauth2_callback(query, user, peer=self._ip, client_ip=self._fwd())
            credlinks_mod.use(broker.linkable_names())      # the credential this sign-in just made links too
            link = credlinks_mod.link(name) if name else ""
            body = {
                "stored": f"<h1>Signed in and stored</h1><p>The credential <b>{link}</b> is in the vault with its "
                          "refresh token; the broker keeps its access token fresh. The agent was told only its "
                          "name. You can close this page.</p>",
                "signed_in": f"<h1>Signed in again</h1><p>The tokens of <b>{link}</b> were replaced. You can close "
                             "this page.</p>",
                "signed_in_meta": f"<h1>Signed in again</h1><p>The tokens of <b>{link}</b> were replaced, but the "
                                  "new sign-in page or scopes could not be saved to its oauth2 setting: check it on "
                                  "the Credentials tab.</p>",
                "state": "<h1>Sign-in not accepted</h1><p>This sign-in is unknown, expired, already finished or was "
                         "started by someone else, so nothing was stored. Start again from the request or the "
                         "credential's page.</p>",
                "denied": "<h1>Not signed in</h1><p>The provider did not sign you in (you may have cancelled), so "
                          "nothing was stored. Start again from the request or the credential's page.</p>",
                "exchange": "<h1>Sign-in failed</h1><p>The token endpoint did not accept the sign-in (the audit log "
                            "has its status and error code), so nothing was stored. Check the client ID, secret and "
                            "redirect URI, then start again.</p>",
                "gone": "<h1>Request not found or already handled</h1><p>Nothing was stored.</p>",
                "store": "<h1>Not stored</h1><p>The sign-in worked but the vault refused the write, so nothing was "
                         "stored. See the history on the Requests tab.</p>",
            }[outcome]
            _page(self, code, body, tab="requests", badge=broker.attention(), user=user)

        def _oauth2_signin_page(self, user, name, status=200, errors=()):
            sc = cfg["secrets"][name]
            o2 = sc["_oauth2"]
            setup = {k: o2[k] for k in ("client_auth", "scope", "resource", "audience", "auth_url") if k in o2}
            setup.setdefault("auth_url", "")
            _page(self, status, oauth2login_mod.signin_form_html(
                name, self._tok(user), setup, o2["token_url"], sc["allowed_hosts"],
                oauth2login_mod.redirect_uri(cfg), errors), tab="credentials", script=peek_mod.JS, user=user)

        def _plan_page(self, req, user):
            """/a/<nonce> for a plan: the whole card, with its own CSRF-protected form. The nonce
            page has no other way to decide a plan."""
            what, note = _describe(req)
            _page(self, 200,
                  f"<h1>Plan request</h1><p><b>{credlinks_mod.links(req.names, tab='policies')}</b></p>{_risk_html(req)}"
                  f"<div class=box>{clients_mod.from_html(req)}<br>{what}</div>"
                  f"<p><small>{note}</small></p>"
                  f"<p><small>Expires in {max(0, int(req.expires - time.time()))}s</small></p>"
                  "<form method=post action='/plans/decide' id=f>"
                  f"<input type=hidden name=nonce value='{html.escape(req.nonce)}'>"
                  f"<input type=hidden name=csrf value='{self._tok(user)}'>"
                  f"{_approve_actions(broker, req)}</form>", tab="requests", badge=broker.attention(), user=user)

        def _plans_post(self, path, form, user):
            """POST /plans/decide and /plans/revoke (CSRF already checked): the only way a plan is
            approved. No notification button, token, hook or link-page button reaches either."""
            peer, fwd = self._ip, self._fwd()
            one = lambda k: (form.get(k) or [""])[0]  # noqa: E731
            if path == "/plans/revoke":
                done = broker.revoke_plan(one("plan")[:40], user, peer, fwd)
                return self._redirect("/clients?note=" + ("planrevoked" if done else "plangone"))
            decision = one("decision")
            gs = one("granted")
            nonce, rid = one("nonce")[:64] or None, one("id")[:64] or None
            code, done = broker.decide_plan(decision, user, rid=rid, nonce=nonce,
                                            granted_s=int(gs) if gs.isascii() and gs.isdigit() and len(gs) < 9 else None,
                                            peer=peer, client_ip=fwd)
            if done is None:
                if code == 409:
                    return _page(self, 409, "<h1>This plan needs a second confirmation</h1><p>Go back, open "
                                 "<b>Approve plan</b> and press <b>Approve anyway</b>. The plan is still "
                                 "waiting.</p>", tab="requests", badge=broker.attention(), user=user)
                if nonce:
                    return _page(self, 400 if code == 400 else 404,
                                 "<h1>That decision could not be applied</h1><p>The plan may already be "
                                 "handled, or the chosen duration is not offered.</p>")
                return self._redirect("/?note=" + ("bad" if code == 400 else "stale"))
            if decision == "deny":
                return (_page(self, 200, "<h1>Denied</h1><p>Nothing was granted.</p>") if nonce else
                        self._redirect("/?note=denied"))
            done.done.wait(15)
            if nonce:
                ok = done.status in ("approved", "released")
                return _page(self, 200 if ok else 500,
                             "<h1>Plan approved</h1><p>The client can now make exactly the listed calls until "
                             "the deadline. You can close this page.</p>" if ok else
                             "<h1>The plan was not started</h1><p>See the history on the Requests tab.</p>")
            return self._redirect("/?note=" + ("planok" if done.status in ("approved", "released") else "bad"))

        def _credential_get(self, user, rid):
            r = broker._by_id.get(rid)
            if r is None or r.mode != "credential" or r.status != "pending" or time.time() > r.expires:
                return _page(self, 404, "<h1>Request not found or already handled</h1>", tab="requests",
                             badge=broker.attention(), user=user)
            broker.log("approval_viewed", user=user, peer=self._ip, client_ip=self._fwd(),
                       request_id=r.id, found=True)
            self._credential_page(r, user)

        def _credential_post(self, user, form):
            """POST /credential (CSRF already checked): deny, or store what the human typed."""
            rid = form.get("id", [""])[0][:64]
            decision = form.get("decision", [""])[0]
            peer, fwd = self._ip, self._fwd()
            r = broker._by_id.get(rid)
            oauth2 = r is not None and r.spec.get("kind") == "oauth2"
            # an oauth2 request is approved only by a finished sign-in; any other by the entered value
            if r is None or r.mode != "credential" or decision not in (
                    "deny", "signin" if oauth2 else "approve"):
                return self._redirect("/?note=stale")
            if decision == "signin":
                one = {k: v[0] for k, v in form.items() if k in ("client_id", "client_secret")}
                form.pop("client_secret", None)
                code, out = broker.oauth2_signin_start(user, one, rid=rid, peer=peer, client_ip=fwd)
                cid = one.get("client_id", "")
                one.clear()
                if code == 422:
                    return self._credential_page(r, user, 422, {"client_id": cid}, out)
                if code != 200:
                    return _page(self, 404, "<h1>Request not found or already handled</h1>", tab="requests",
                                 badge=broker.attention(), user=user)
                return self._oauth2_go(user, out)
            if decision == "deny":
                code, done = broker.decide_via("dashboard", rid, "deny", user, peer=peer, client_ip=fwd)
                if done is None:
                    return self._redirect("/?note=stale")
                return _page(self, 200, "<h1>Denied</h1><p>Nothing was stored.</p>", tab="requests",
                             badge=broker.attention(), user=user)
            one = {k: v[0] for k, v in form.items() if k in (
                "name", "hosts", "cred_mode", "no_hosts", "var", "token", "username", "password", "allow_ws")}
            code, done, errs, values = broker.submit_credential(rid, one, user, peer=peer, client_ip=fwd)
            one.clear()
            form.pop("token", None)
            form.pop("password", None)
            form.pop("username", None)
            if code == 422:
                return self._credential_page(r, user, 422, values, errs)
            if done is None or code != 200:
                return _page(self, 410 if code == 410 else 404,
                             "<h1>Request not found or already handled</h1>", tab="requests",
                             badge=broker.attention(), user=user)
            done.done.wait(15)          # the vault write runs in the background; say how it ended
            if done.status in ("approved", "released"):
                if done.spec.get("ws_change"):
                    return _page(self, 200, f"<h1>Saved</h1><p>The WebSocket setup of <b>{credlinks_mod.link(done.names[0])}"
                                 "</b> was changed. You can close this page.</p>", tab="requests",
                                 badge=broker.attention(), user=user)
                return _page(self, 200, f"<h1>Stored</h1><p>The credential <b>{credlinks_mod.link(done.names[0])}</b> "
                             "is in the vault. The agent was told only its name. You can close this page.</p>",
                             tab="requests", badge=broker.attention(), user=user)
            if done.status == "failed":
                return _page(self, 500, "<h1>Not stored</h1><p>The vault refused the write, so nothing "
                             f"was stored: {html.escape(done.error or 'unknown error')}. The request has "
                             "ended; ask the agent to request it again.</p>", tab="requests",
                             badge=broker.attention(), user=user)
            _page(self, 202, "<h1>Storing...</h1><p>The vault write is still running. Check the history "
                  "on the Requests tab.</p>", tab="requests", badge=broker.attention(), user=user)

        def _clients_post(self, path, form, user):
            """POST /enroll/decide, /clients/rename|revoke|remove (CSRF already checked). Only
            this authenticated approver listener can reach them: no notification button, link,
            token or hook decides an enrollment."""
            peer, fwd = self._ip, self._fwd()
            one = lambda k: (form.get(k) or [""])[0]  # noqa: E731
            if path == "/enroll/decide":
                status, _e = broker.decide_enrollment(one("id")[:40], one("decision"), one("name")[:40],
                                                      user, peer, fwd)
                return self._redirect("/?note=" + {
                    "approved": "enrolled", "denied": "enrolldeny", "name_taken": "enrollname",
                    "name_invalid": "enrollname", "not_saved": "enrollsave", "full": "enrollsave"
                }.get(status, "stale"))
            cid = one("id")[:12]
            if path == "/clients/rename":
                res = broker.rename_client(cid, one("name")[:40], user, peer, fwd)
                tag = {"renamed": "renamed", "name_taken": "taken", "name_invalid": "taken",
                       "not_saved": "nosave", "missing": "missing"}.get(res, "missing")
            elif path == "/clients/revoke":
                res = broker.revoke_client(cid, user, peer, fwd)
                tag = {"revoked": "revoked", "memory_only": "revokedmem", "already": "revoked"}.get(res, "missing")
            elif path == "/clients/disable":
                res = broker.disable_client(cid, user, peer, fwd)
                tag = {"disabled": "disabled", "memory_only": "disabledmem", "already": "disabled",
                       "revoked": "isrevoked"}.get(res, "missing")
            elif path == "/clients/enable":
                res = broker.enable_client(cid, user, peer, fwd)
                tag = {"enabled": "enabled", "memory_only": "enabledmem", "not_disabled": "notdisabled"}.get(res, "missing")
            elif path == "/clients/remove":
                res = broker.remove_client(cid, user, peer, fwd)
                tag = {"removed": "removed", "active": "active", "not_saved": "nosave"}.get(res, "missing")
            elif path == "/clients/admin_read":
                raw = one("hours")
                hours = int(raw) if raw in ("0", "8", "168") else None
                res = broker.set_admin_read(cid, hours, user, peer, fwd) if hours is not None else "bad"
                tag = {"on": "adminon", "off": "adminoff", "already_off": "adminoff", "bad": "adminbad",
                       "inactive": "adminnotact"}.get(res, "missing")
            else:
                return _page(self, 404, "<h1>Not found</h1>", nav=False)
            return self._redirect("/clients?note=" + tag)

        def _fragment(self, code, body):
            raw = emailsafe_mod.shield(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(raw)

        def _settings_page(self, user, note="", counts=(0, 0)):
            token = self._tok(user)
            took, later = counts
            notes = {"push_removed": "Device removed.",
                     "push_test_ok": "Test push sent. It should arrive even with the browser closed.",
                     "push_failed": "The test push was not delivered to any device.",
                     "yoloon": "YOLO mode is on: every request is approved without asking until it ends.",
                     "yolowaiting": "YOLO mode is on: every request is approved without asking until it ends. "
                                    f"It also approved {took} waiting request{'' if took == 1 else 's'}"
                                    + (f", and approves {later} more once {'its' if later == 1 else 'their'} "
                                       "risk rating arrives." if later else "."),
                     "yolooff": "YOLO mode is off. Requests ask for approval again.",
                     "yolowasoff": "YOLO mode was already off.",
                     "yolobad": f"YOLO mode was not turned on: choose 1 minute to {yolo_mod.duration_text(yolo_mod.MAX_MINUTES)} "
                                "and tick the confirmation."}
            msg = notes.get(note, "")
            auto = _AUTO_LABEL[broker.auto_approve_max()]
            push_row = self._push_enable_row(token) if broker.push is not None else ""
            devices = self._push_devices(token) if broker.push is not None else ""
            _page(self, 200,
                  "<h1>Settings</h1>"
                  f"<div class=flash{'' if msg else ' hidden'}>{html.escape(msg)}</div>"
                  "<section class=card><h2>Broker</h2><div class=srow><div class=t>"
                  "<b>Auto-approve</b><small class=muted>"
                  f"{html.escape(auto[0].upper() + auto[1:])}."
                  " The ceiling for secrets set to always allow, and for Always approvals unless the "
                  "approver chose Always on a request rated higher (that approval then covers up to its "
                  "level); set in the broker config (risk.auto_approve_max).</small></div></div>"
                  "<div class=srow><div class=t><b>Notifications</b><small class=muted>"
                  f"{html.escape(presence_mod.describe(broker.presence_cfg))}</small></div></div>"
                  + ("<div class=srow><div class=t><b>Approval prompt delivery</b><small class=muted id=delivery-settings>"
                     + "<br>".join(_delivery_lines(broker)) + "</small></div></div>"
                     if _delivery_lines(broker) else "") +
                  "<div class=srow><div class=t><b>Plans</b><small class=muted>"
                  f"{html.escape(plans_mod.describe_config(broker.plans_cfg))}. Set in the broker config "
                  "(plans); a plan lasts at most until its deadline and ends on a restart.</small></div></div>"
                  "<div class=srow><div class=t><b>Standing approvals</b><small class=muted>"
                  f"{html.escape(grants_mod.describe(broker.grants_cfg, broker.auto_approve_max()))}. "
                  "Durations are set in the broker config (timed_grants).</small></div></div>"
                  + self._description_row() + "</section>"
                  + yolo_mod.settings_card_html(broker.yolo_state(), token, time.time()) +
                  "<section class=card><h2>This browser</h2>"
                  "<div class=srow><div class=t><b>Notifications while this page is open</b>"
                  "<small id=notify-state class=muted></small></div>"
                  "<button id=notify class=btn type=button hidden></button></div>"
                  + push_row +
                  "<div class=srow><div class=t><b>Test</b>"
                  "<small id=notify-why class=muted>Shows a notification on this device.</small></div>"
                  "<button id=notify-test class=btn type=button hidden>Send a test notification"
                  "</button></div>" + self._sw_block() + "</section>" + devices,
                  script=_DASH_JS, tab="settings", user=user)

        def _yolo_confirm(self, user, raw):
            """GET /yolo?minutes=N: the red confirmation step (nothing changes until it is posted)."""
            minutes = int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 3 else None
            if minutes is None or not yolo_mod.minutes_ok(minutes):
                return self._redirect("/settings?note=yolobad#yolo")
            _page(self, 200, yolo_mod.confirm_html(minutes, self._tok(user), broker.yolo_state(), time.time(),
                                                   broker.yolo_waiting()),
                  tab="settings", user=user)

        def _yolo_post(self, path, form, user):
            """POST /yolo/on (minutes + the ticked confirmation) and /yolo/off. CSRF and origin were checked."""
            if path == "/yolo/off":
                was = broker.yolo_disable(user, "dashboard", self._ip, self._fwd())
                return self._redirect("/settings?note=" + ("yolooff" if was else "yolowasoff") + "#yolo")
            raw = form.get("minutes", [""])[0]
            minutes = int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 3 else None
            if form.get("confirm", [""])[0] != "yes" or minutes is None:
                return self._redirect("/settings?note=yolobad#yolo")
            try:
                st = broker.yolo_enable(minutes, user, "dashboard", self._ip, self._fwd())
            except ValueError:
                return self._redirect("/settings?note=yolobad#yolo")
            took, later = st.get("waiting_approved", 0), st.get("waiting_rating", 0)
            return self._redirect(f"/settings?note=yolowaiting&n={took}&r={later}#yolo" if took or later
                                  else "/settings?note=yoloon#yolo")

        def _description_row(self):
            """Approver-only: how request descriptions were produced since start, by reason class and
            by rejecting check (fixed names and counts; never any text). Not part of /v1/status or any
            agent view, so an agent cannot use it to tune replies against the checks."""
            ds = broker._description_stats()
            fmt = lambda t: ", ".join(f"{html.escape(k)} {v}" for k, v in t.items()) or "none"
            return ("<div class=srow><div class=t><b>Request descriptions since start</b><small class=muted>"
                    f"{ds['model']} written by the AI model, {ds['deterministic']} plain auto lines. "
                    f"Reasons: {fmt(ds['by_reason'])}. Checks that rejected a reply: {fmt(ds['by_rule'])}."
                    "</small></div></div>")

        def _sw_block(self):
            # Filled in by _DASH_JS; the expected version comes from the same constant /sw.js serves
            def row(id_, label):
                return (f"<div class=srow><div class=t><b>{label}</b>"
                        f"<small id={id_} class=muted>...</small></div></div>")
            return (
                f"<div id=sw-box data-expected='{html.escape(SW_VERSION)}'>"
                "<div class=srow><div class=t><b>Service worker</b>"
                "<small id=sw-note class=muted></small></div>"
                "<span id=sw-status class='pill plain'>Checking</span></div>"
                + row("sw-expected", "Expected (server)") + row("sw-running", "Running (active worker)")
                + row("sw-waiting", "Waiting / installing")
                + row("sw-controlled", "This tab is controlled by the worker")
                + row("sw-reg", "Registration") + row("sw-sub", "Push subscription")
                + row("sw-caches", "Caches")
                + row("sw-upd", "Last update check of the worker script")
                + row("sw-log", "Recent worker events on this browser (newest last)")
                + "<div class=srow><div class=t>"
                "<button id=sw-update class=btn type=button hidden>Update worker now</button> "
                "<button id=sw-clear class=btn type=button hidden>Clear caches</button> "
                "<button id=sw-recheck class=btn type=button>Recheck</button></div></div></div>")

        def _push_enable_row(self, token):
            return (
                "<div class=srow><div class=t><b>Notifications with the browser closed</b>"
                "<small id=push-state class=muted></small></div>"
                f"<button id=push-enable class=btn type=button hidden data-key='"
                f"{html.escape(broker.push.public_key())}' data-csrf='{token}'>Enable on this "
                "device</button></div>")

        def _push_devices(self, token):
            rows = []
            for d in broker.push.devices():
                when = localtime_mod.tag(d["created"], "d") or "an unknown date"
                ok = d["last_ok"]
                status = (f"<span class='pill bad'>has not confirmed pushes since "
                          f"{localtime_mod.tag(d['unconfirmed_since'])}</span>"
                          if d.get("unconfirmed_since") else
                          "<span class='pill ok'>last delivery OK</span>" if ok else
                          f"<span class='pill bad'>{html.escape(str(d['last_error']))[:60]}</span>"
                          if d["last_error"] else "<span class='pill plain'>not used yet</span>")
                rows.append(
                    f"<li><div class=t><b>{html.escape(_agent_label(d['agent']))}</b>"
                    f"<small class=muted>{html.escape(d['user'])}, added {when}</small></div>"
                    f"{status}"
                    "<form method=post action='/push/revoke' class=inline>"
                    f"<input type=hidden name=id value='{html.escape(d['id'])}'>"
                    f"<input type=hidden name=csrf value='{token}'>"
                    "<button class='btn sm deny'>Remove</button></form></li>")
            test = ("<form method=post action='/push/test' class=inline>"
                    f"<input type=hidden name=csrf value='{token}'>"
                    "<button class='btn sm'>Send a test push</button></form>" if rows else "")
            return (
                "<section class='card flush'><div class=chead><h2>Devices receiving push</h2>"
                f"{test}</div>"
                "<p class=cnote><small class=muted>The message carries only the secret names; "
                "decisions still happen here, after you sign in.</small></p>"
                f"<ul class=devices>{''.join(rows) or '<li class=muted>No devices yet.</li>'}</ul>"
                "</section>")

        def _json(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _service_worker(self):
            raw = _SERVICE_WORKER.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-SW-Version", SW_VERSION)
            self.send_header("Service-Worker-Allowed", "/")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _static(self, path):
            """Manifest and home-screen icon: static, behind the same peer/identity check as every page
            (the manifest link sends credentials; the icon is also inlined in each page as a data: URI)."""
            if path in _PNG_ICONS:
                raw, ctype = _PNG_ICONS[path], "image/png"
            else:
                raw, ctype = json.dumps(_MANIFEST).encode(), "application/manifest+json; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _redirect(self, where):
            self.send_response(303)
            self.send_header("Location", where)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _nonce(self):
            parts = self.path.split("?")[0].strip("/").split("/")
            return parts[1] if len(parts) == 2 and parts[0] == "a" else None

        def _machines_post(self, path, form, user):
            """Policies > Machines: the approver edits the machine directory (labels only), applies or discards an
            agent's proposal, or imports a JSON list."""
            one = lambda k, n=300: (form.get(k) or [""])[0][:n]      # noqa: E731
            m = broker.machines
            if path == "/policies/machines/save":
                split = lambda v: [x for x in re.split(r"[\s,]+", v) if x]     # noqa: E731
                ok, msg = m.set(one("name", 100), split(one("addresses", 4000)), split(one("fingerprints", 1000)),
                                one("note", 300), user, "dashboard", replace_from=one("replace_from", 100) or None)
                note = (f"<p>Machine saved: {html.escape(machines_mod.clean_name(one('name', 100)) or '')}.</p>" if ok
                        else f"<p>The machine was not saved: {html.escape(msg)}.</p>")
                return self._policies_page(user, note, status=200 if ok else 400)
            if path == "/policies/machines/remove":
                done = m.remove(one("name", 100), user, "dashboard")
                return self._policies_page(user, "<p>Machine removed.</p>" if done else
                                           "<p>That machine is no longer listed.</p>")
            if path == "/policies/machines/import":
                try:
                    raw = json.loads(one("json", MACHINES_FORM_LIMIT))
                except ValueError:
                    return self._policies_page(user, "<p>The import was not read: it is not valid JSON.</p>",
                                               status=400)
                entries, problems = machines_mod.parse_entries(raw)
                if not entries:
                    return self._policies_page(user, "<p>Nothing was imported: "
                                               + html.escape("; ".join(problems[:3]) or "no machines") + ".</p>",
                                               status=400)
                out = m.import_entries(entries, user, "dashboard")
                skipped = f" {len(problems)} entr{'y was' if len(problems) == 1 else 'ies were'} skipped." if problems else ""
                return self._policies_page(user, f"<p>Imported: {out['added']} added, {out['updated']} updated, "
                                                 f"{out['unchanged']} unchanged.{skipped}</p>")
            if path in ("/policies/machines/apply", "/policies/machines/discard"):
                sid = one("id", 40)
                if path.endswith("/apply"):
                    out = m.apply_staged(sid, user, expect=one("preview", 64) or "-")
                    note = ("<p>That proposal is no longer waiting.</p>" if out is None else
                            "<p>Nothing was applied: the machine list changed since that page was shown. Check the "
                            "proposal again below.</p>" if out == m.CHANGED else
                            f"<p>Proposal applied: {out['added']} added, {out['updated']} updated, "
                            f"{out['unchanged']} unchanged.</p>")
                else:
                    note = ("<p>Proposal discarded.</p>" if m.discard_staged(sid, user) else
                            "<p>That proposal is no longer waiting.</p>")
                return self._policies_page(user, note)
            return _page(self, 404, "<h1>Not found</h1>")

        def _policies_page(self, user, note="", status=200, prefill=None):
            """The Policies tab: only what spans credentials (or names one that is gone). Everything that belongs
            to one credential is on that credential's page."""
            _, shared = broker.standing_by_credential()
            rules = broker.shared_config_rules()
            cnames = broker.clients.names()
            body = ("<p class=hint>Policies for a single credential live on that credential's page "
                    "(<a href='/credentials'>Credentials</a>, then its Policies tab). This page lists only "
                    "policies that cover several credentials, or name one that no longer exists.</p>")
            if shared:
                body += credpolicy_mod.shared_standing_section(shared, self._tok(user), cnames)
            if rules:
                body += credpolicy_mod.shared_rules_section(rules, cnames)
            if not shared and not rules:
                body += "<div class='card empty'>No policy covers more than one credential.</div>"
            body += _machines_section(broker.machines, self._tok(user), prefill)
            body += _servers_section(broker.servers.entries(), self._tok(user))
            if not broker.grants_cfg["enabled"]:
                body += "<p><small class=muted>Time-boxed grants are turned off.</small></p>"
            elif n := sum(not grants_mod.is_always(g) for g in broker.active_grants()):   # the panic button (7.2)
                body += ("<div class=card><form method=post action='/grants/revoke_all' class=inline>"
                         f"<input type=hidden name=csrf value='{html.escape(self._tok(user), quote=True)}'>"
                         f"<button class='btn deny'>Revoke all {n} timed grant{'' if n == 1 else 's'}</button>"
                         "</form> <small class=muted>Every client, every credential. Always approvals and rules "
                         "stay.</small></div>")
            _page(self, status, f"<h1>Policies</h1>{note}{body}", script=_GRANTS_JS, tab="policies",
                  badge=broker.attention(), user=user)

        def _credentials_page(self, user, note="", status=200, q=""):
            flash = f"<div class=flash>{note}</div>" if note else ""
            per, _ = broker.standing_by_credential()
            counts = {n: credpolicy_mod.counts(n, sc, per.get(n, []), broker.config_rules_for(n))["total"]
                      for n, sc in cfg["secrets"].items()}
            _page(self, status, crededitor_mod.list_section(cfg["secrets"], flash, q, counts), tab="credentials",
                  script=crededitor_mod.JS + peek_mod.JS, badge=broker.attention(), user=user, wide=True)

        def _credential_edit(self, user, name, meta=None, stored=None, status=200, **kw):
            """The edit page for `name`. Reads the vault for the stored metadata (the diff and the concurrency
            hash are against what the vault holds now)."""
            if stored is None:
                try:
                    stored = broker.credential_stored_meta(name)
                except (OSError, ValueError, KeyError, BackendError):
                    return _page(self, 502, "<h1>Could not read the vault</h1>", tab="credentials", user=user)
            can_write = backend_base.CAP_SET_META in broker.backend.capabilities
            sc = cfg["secrets"][name]
            blocked = ("This is the broker's own key and cannot be changed here" if broker.is_internal_secret(name)
                       else "This item has no broker metadata yet (adopted with defaults): save it once above "
                            "to give it its own, then it can be renamed or deleted" if sc.get("auto") else "")
            dialog = kw.pop("dialog", None)     # (which, message): a refused rename/delete/remove, re-opened
            extra = "" if kw.get("preview") is not None else crededitor_mod.manage_section(
                name, self._tok(user), crededitor_mod.digest(stored), broker.credential_bindings(name),
                can_write=can_write, blocked=blocked, aliases=stored.get("aliases") or [], dialog=dialog,
                new_name=kw.pop("new_name", ""))
            revealed = kw.pop("revealed", None)
            values = "" if kw.get("preview") is not None or broker.is_internal_secret(name) else \
                crededitor_mod.values_section(name, sc, self._tok(user), crededitor_mod.digest(stored),
                                              can_write=can_write, revealed=revealed, dialog=dialog)
            if sc.get("_oauth2") and kw.get("preview") is None and not broker.is_internal_secret(name):
                values = oauth2login_mod.signin_again_html(name) + values
            if kw.get("preview") is None:
                per, _ = broker.standing_by_credential()
                c = credpolicy_mod.counts(name, sc, per.get(name, []), broker.config_rules_for(name))
                kw.setdefault("chrome", crededitor_mod.tabs_html(name, "settings", c["total"]))
                kw.setdefault("summary", crededitor_mod.summary_html(name, c))
            _page(self, status, crededitor_mod.edit_section(
                name, stored if meta is None else meta, self._tok(user), stored, can_write=can_write,
                extra=extra, values=values, **kw),
                tab="credentials", script=crededitor_mod.JS + peek_mod.JS, badge=broker.attention(), user=user, wide=True)

        def _credential_policies(self, user, name, note="", status=200, ssh_hosts=None, ssh_rules=None,
                                 auto_rules=None, guidance_draft=None, ws_allow=None):
            """A credential's page on its Policies sub-tab: every per-credential policy in one place. The policy
            forms answer with this page (same note, same status). `note` is a ready-made HTML snippet;
            the three states re-render a refused or saved form (see the section cards)."""
            sc = cfg["secrets"].get(name)
            if sc is None:
                return _page(self, 404, "<h1>Not found</h1>", tab="credentials", user=user)
            per, _ = broker.standing_by_credential()
            rows, cfg_rules = per.get(name, []), broker.config_rules_for(name)
            c = credpolicy_mod.counts(name, sc, rows, cfg_rules)
            ctx = credpolicy_mod.PolicyCtx(
                csrf=self._tok(user), usage_ssh=broker.ssh_rule_usage, usage_auto=broker.auto_rule_usage,
                client_names=broker.clients.names(), client_choices=broker.clients.active_choices(),
                standing_rows=rows, config_rules=cfg_rules, grants_enabled=broker.grants_cfg["enabled"],
                states={"ssh_hosts": ssh_hosts, "ssh_rules": ssh_rules, "auto_rules": auto_rules, "ws_allow": ws_allow,
                        "guidance": {"draft": guidance_draft,
                                     "available": bool(getattr(broker.summarizer, "completion_model", None))}})
            off = ("" if backend_base.CAP_SET_META in broker.backend.capabilities else
                   "<p class=err>This vault backend cannot store metadata, so policies cannot be changed here.</p>")
            page = (f"<div class=ced><h1>Edit {html.escape(name)}</h1>"
                    f"{crededitor_mod.tabs_html(name, 'policies', c['total'])}{note}{off}"
                    f"{credpolicy_mod.body(name, sc, ctx)}"
                    + (rulesprop_mod.section_html(broker.readonly_store, broker.exec_cfg["readonly"], ctx.csrf, name)
                       if sc.get("ssh") else "") + "</div>")
            _page(self, status, page, tab="credentials", badge=broker.attention(), user=user, wide=True,
                  script=_GRANTS_JS + guidance_mod.JS + sshhosts_mod.JS)

        def _credential_value_post(self, name, action, one, user):
            """Show, replace, add or remove one value. A value only ever appears in a reveal reply; every other
            page re-renders from the vault, so nothing the human typed is echoed back."""
            who = dict(peer=self._ip, client_ip=self._fwd())
            var = one("var").strip()[:64]
            # the multi-line box (a textarea) wins when filled; browsers send its line ends as CRLF
            value = one("value_ml").replace("\r\n", "\n") if one("value_ml") else one("value")
            if action == "reveal":
                res = broker.reveal_value(name, var, user, **who)
                if "application/json" in (self.headers.get("Accept") or ""):
                    if res["status"] == "ok":
                        return self._json(200, {"value": res["value"]})
                    return self._json(429 if res["reason"] == "rate_limited" else 400 if res["status"] == "refused"
                                      else 500, {"error": res["message"]})
                if res["status"] == "ok":
                    return self._credential_edit(user, name, revealed=(var, res["value"]))
            elif action == "value":
                res = broker.replace_value(name, var, value, user, **who)
                flash = f"No change: {var}" if res.get("unchanged") else f"Value replaced: {var}"
            elif action == "value/add":
                res = broker.add_value(name, var, value, one("old_sha"), user,
                                       confirm=one("confirm") == "1", **who)
                flash = f"Value added: {var}"
            else:
                res = broker.remove_value(name, var, one("old_sha"), user, confirm=one("confirm") == "1", **who)
                flash = f"Removed from the vault: {var}" + (
                    " (its vault field is still used by another variable, so the field stays)"
                    if res.get("outcome") == "field_kept" else "")
            if res["status"] == "ok":
                return self._credential_edit(user, name, flash=flash)
            code = {"conflict": 409, "failed": 500}.get(res["status"], 429 if res["reason"] == "rate_limited" else 400)
            if action == "value/remove" and res["status"] != "conflict":
                return self._credential_edit(user, name, status=code, dialog=(f"remove:{var}", res["message"]))
            return self._credential_edit(user, name, status=code, error=res["message"])

        def _credential_new(self, user, status=200, **kw):
            _page(self, status, crededitor_mod.new_section(
                self._tok(user), can_write=backend_base.CAP_SET_META in broker.backend.capabilities, **kw),
                tab="credentials", script=crededitor_mod.JS + peek_mod.JS, badge=broker.attention(), user=user,
                wide=True)

        def _credentials_post(self, path, form, user):
            parts = path.split("/")          # ["", "credentials", name, action] or ["", "credentials", "new"]
            one = lambda k: form.get(k, [""])[0]  # noqa: E731
            if parts[2:] == ["new"]:
                kind = one("kind") or "token"
                # numbered rows (the form parser drops blank fields, so plain repeats could pair a name with
                # the wrong value)
                pairs = [(one(f"key_name_{i}"), one(f"key_value_{i}")) for i in range(crededitor_mod.MAX_PAIRS)]
                names = [n for n, _ in pairs]
                res = broker.create_credential(one("name"), one("allowed_hosts"), one("value"), user,
                                               peer=self._ip, client_ip=self._fwd(), kind=kind,
                                               username=one("username"), password=one("password"), pairs=pairs)
                if res["status"] == "created":
                    return self._credentials_page(user, f"Created: {html.escape(one('name'))}")
                # only the non-secret fields go back: the name, the hosts, the kind and the variable names
                return self._credential_new(user, status=500 if res["status"] == "failed" else 400,
                                            name=one("name"), hosts=one("allowed_hosts"), error=res["message"],
                                            kind=kind, key_names=[n[:64] for n in names] if kind == "keys" else ())
            name = parts[2] if len(parts) >= 4 else ""
            action = "/".join(parts[3:])
            if action == "signin" and name in cfg["secrets"] and cfg["secrets"][name].get("_oauth2"):
                entered = {k: one(k) for k in ("auth_url", "scope", "client_id", "client_secret")}
                form.pop("client_secret", None)
                code, out = broker.oauth2_signin_start(user, entered, name=name, peer=self._ip,
                                                       client_ip=self._fwd())
                entered.clear()
                if code == 422:
                    return self._oauth2_signin_page(user, name, 422, out)
                if code != 200:
                    return _page(self, 404, "<h1>Not found</h1>")
                return self._oauth2_go(user, out)
            if name not in cfg["secrets"] or action not in ("preview", "save", "rename", "delete", "fingerprint",
                                                            "reveal", "value", "value/add", "value/remove",
                                                            "alias/remove"):
                return _page(self, 404, "<h1>Not found</h1>")
            if action in ("reveal", "value", "value/add", "value/remove"):
                return self._credential_value_post(name, action, one, user)
            if action == "alias/remove":
                res = broker.remove_alias(name, one("alias"), one("old_sha"), user, peer=self._ip,
                                          client_ip=self._fwd())
                if res["status"] == "ok":
                    return self._credential_edit(user, name, flash=f"Alias removed: {one('alias')[:64]}")
                code = 409 if res["status"] == "conflict" else 500 if res["status"] == "failed" else 400
                return self._credential_edit(user, name, status=code, error=res["message"],
                                             conflict=res["status"] == "conflict")
            if action in ("rename", "delete"):
                if action == "rename":
                    res = broker.rename_credential(name, one("new_name"), one("old_sha"), user,
                                                   keep_alias=one("keep_alias") == "1",
                                                   peer=self._ip, client_ip=self._fwd())
                    done, flash = res["status"] == "renamed", f"Renamed {html.escape(name)} to {html.escape(one('new_name'))}"
                else:
                    res = broker.delete_credential(name, one("typed"), user, peer=self._ip, client_ip=self._fwd())
                    done, flash = res["status"] == "deleted", f"Deleted {html.escape(name)}"
                if done:
                    return self._credentials_page(user, flash)
                code = 409 if res["status"] == "conflict" else 500 if res["status"] == "failed" else 400
                if res["status"] == "conflict":
                    return self._credential_edit(user, name, status=code, error=res["message"], conflict=True)
                # the refusal's fixed message goes inside the dialog it came from, which is shown open again
                return self._credential_edit(user, name, status=code, dialog=(action, res["message"]),
                                             new_name=one("new_name")[:41] if action == "rename" else "")
            try:
                stored = broker.credential_stored_meta(name)
            except (OSError, ValueError, KeyError, BackendError):
                return _page(self, 502, "<h1>Could not read the vault</h1>", tab="credentials", user=user)
            if action == "fingerprint":
                flat = {k: v[0] for k, v in form.items()}
                try:
                    cand = crededitor_mod.build(crededitor_mod.base_from_form(flat, stored), flat)
                except ValueError as e:
                    return self._credential_edit(user, name, stored=stored, status=400, error=str(e)[:200])
                entry = one("fp_host").strip()
                res = broker.fetch_certificate(name, entry, cand.get("allowed_hosts") or [], user,
                                               peer=self._ip, client_ip=self._fwd())
                if res["status"] != "ok":
                    return self._credential_edit(user, name, stored=stored, meta=cand, status=400,
                                                 error="Could not fetch a certificate: " + res["message"])
                return self._credential_edit(user, name, stored=stored,
                                             meta=crededitor_mod.add_pin(cand, res["details"]["fingerprint"]),
                                             fetched=crededitor_mod.fetched_html(entry, res["details"]))
            from_form = "meta_json" not in form      # Save on the edit form itself, not on the review page
            if action == "preview" or from_form:
                if crededitor_mod.digest(stored) != one("old_sha"):
                    broker.log("credential_change_refused", reason="conflict", secret=name, user=user,
                               peer=self._ip, client_ip=self._fwd())
                    return self._credential_edit(user, name, stored=stored, status=409, conflict=True)
                try:
                    flat = {k: v[0] for k, v in form.items()}
                    cand = crededitor_mod.build(crededitor_mod.base_from_form(flat, stored), flat)
                    new_name, _e = Broker._entry(cfg["secrets"][name]["_item"], cand)
                    if new_name != name:
                        raise ValueError("Renaming is not supported here: the name must stay the same")
                except ValueError as e:
                    return self._credential_edit(user, name, stored=stored, status=400, error=str(e)[:200],
                                                 meta=locals().get("cand"))
                widen = crededitor_mod.widened(stored, cand)
                if action == "preview" or widen:
                    # a widening change is never saved straight from the form: the human sees the diff and
                    # ticks the box on the review page (a confirm_widen sent with the form is ignored)
                    return self._credential_edit(user, name, stored=stored, preview=cand, widen=widen)
                confirm = False
            else:
                try:
                    cand = json.loads(one("meta_json")[:crededitor_mod.MAX_JSON])
                except ValueError:
                    cand = None
                confirm = one("confirm_widen") == "1"
            res = broker.set_credential_meta(name, cand, one("old_sha"), user, confirm_widen=confirm,
                                             peer=self._ip, client_ip=self._fwd())
            if res["status"] in ("saved", "unchanged"):
                return self._credentials_page(
                    user, f"{'Saved' if res['status'] == 'saved' else 'No changes'}: {html.escape(name)}")
            if res["status"] == "conflict":
                return self._credential_edit(user, name, stored=res.get("current"), status=409, conflict=True)
            if res["reason"] == "needs_confirmation":
                return self._credential_edit(user, name, stored=stored, status=400, preview=cand,
                                             widen=res["widen"], error=res["message"])
            return self._credential_edit(user, name, stored=stored, status=500 if res["status"] == "failed" else 400,
                                         error=res["message"], meta=cand if isinstance(cand, dict) else None)

        def _clients_page(self, user, note="", status=200):
            token = self._tok(user)
            # the approvals that belong to a client live together under the clients: plans, then sessions
            _page(self, status, clients_mod.clients_section(broker, token, flash=note)
                  + plans_mod.active_table_html(broker.active_plans(), token)
                  + sessions_mod.sessions_section(broker, token),
                  script=_GRANTS_JS + clientspage_mod.JS, tab="clients", badge=broker.attention(), user=user)

        def do_GET(self):
            if not self._canonical_ok():
                return
            if self.path.split("?", 1)[0] == "/push/receipt":   # POST only, and never with an identity
                self.close_connection = True
                return self._json(405, {"ok": False})
            user = self._user()
            if user is None:
                return
            credlinks_mod.use(broker.linkable_names())      # names this page may link to (the catalog now)
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/sw.js" and broker.push is not None:
                return self._service_worker()
            if u.path == "/manifest.webmanifest" or u.path in _PNG_ICONS:
                return self._static(u.path)
            if u.path == "/":
                q = urllib.parse.parse_qs(u.query)
                frag = q.get("fragment", [""])[0] == "1"
                if not frag:
                    broker.log("dashboard_viewed", peer=self._ip, client_ip=self._fwd())
                return self._dashboard(user, fragment=frag, note=(q.get("note") or [""])[0][:12], q=q)
            if self.path.split("?")[0].rstrip("/") == "/history":
                # the old standalone table: the same list now lives on the Requests tab
                q = urllib.parse.parse_qs(u.query)
                keep = [("view", "all")] + [(k, (q.get(k) or [""])[0][:60])
                                            for k in ("outcome", "secret", "mode") if (q.get(k) or [""])[0]]
                return self._redirect("/?" + urllib.parse.urlencode(keep))
            if u.path.startswith("/credential/"):
                return self._credential_get(user, u.path[len("/credential/"):][:64])
            if u.path == oauth2login_mod.CALLBACK_PATH:
                return self._oauth2_callback(user, u.query)
            if u.path.startswith("/request/"):
                q = urllib.parse.parse_qs(u.query)
                return self._request_detail(user, u.path[len("/request/"):],
                                            q.get("fragment", [""])[0] == "1")
            if self.path.split("?")[0].rstrip("/") == "/settings":
                q = urllib.parse.parse_qs(u.query)
                return self._settings_page(user, (q.get("note") or [""])[0][:12],
                                           tuple(_small_count((q.get(k) or [""])[0]) for k in ("n", "r")))
            if u.path.rstrip("/") == "/yolo":
                return self._yolo_confirm(user, (urllib.parse.parse_qs(u.query).get("minutes") or [""])[0])
            if self.path.split("?")[0].rstrip("/") == "/policies":
                broker.log("policies_viewed", peer=self._ip, client_ip=self._fwd())
                q = urllib.parse.parse_qs(u.query)
                return self._policies_page(user, prefill={"address": (q.get("machine_addr") or [""])[0][:260],
                                                          "fp": (q.get("machine_fp") or [""])[0][:60]})
            if self.path.split("?")[0].rstrip("/") == "/credentials":
                broker.log("credentials_viewed", peer=self._ip, client_ip=self._fwd())
                return self._credentials_page(user, q=(urllib.parse.parse_qs(u.query).get("q") or [""])[0])
            if u.path == "/credentials/new":
                return self._credential_new(user)
            if u.path.startswith("/credentials/") and u.path.endswith("/signin") and u.path.count("/") == 3:
                nm = u.path[len("/credentials/"):-len("/signin")]
                if nm not in cfg["secrets"] or not cfg["secrets"][nm].get("_oauth2"):
                    return _page(self, 404, "<h1>Not found</h1>", tab="credentials", user=user)
                return self._oauth2_signin_page(user, nm)
            if u.path.startswith("/credentials/") and u.path.count("/") == 2:
                nm = u.path[len("/credentials/"):]
                if nm not in cfg["secrets"]:
                    return _page(self, 404, "<h1>Not found</h1>", tab="credentials", user=user)
                if (urllib.parse.parse_qs(u.query).get("tab") or [""])[0] == "policies":
                    return self._credential_policies(user, nm)
                return self._credential_edit(user, nm)
            if self.path.split("?")[0].rstrip("/") == "/clients":
                q = urllib.parse.parse_qs(u.query)
                return self._clients_page(user, _CLIENT_NOTES.get((q.get("note") or [""])[0][:12], ""))
            if u.path == approver_mod.LINK_PATH:
                # the approver apps: "where is the client API?", answered only to the signed-in approver
                status, location, message = approver_mod.link_answer(broker, u.query)
                broker.log("approver_link", status=status, peer=self._ip, client_ip=self._fwd())
                if location:
                    return self._redirect(location)
                return _page(self, status, f"<h1>ASB Approver</h1><p>{html.escape(message)}</p>", user=user)
            nonce = self._nonce()
            req = broker._by_nonce.get(nonce) if nonce else None
            broker.log("approval_viewed", user=self.headers.get(
                cfg.get("identity_header", "X-authentik-username"), ""), peer=self._ip,
                client_ip=self._fwd(), request_id=req.id if req else None,
                found=bool(req and req.status == "pending" and time.time() <= req.expires))
            if req is None or req.status != "pending" or time.time() > req.expires:
                return _page(self, 404, "<h1>Request not found or already handled</h1>")
            if req.mode == "credential":
                return self._credential_page(req, user)
            if req.mode == "plan":
                return self._plan_page(req, user)
            what, note = _describe(req)
            adv = _advanced_html(f"{_risk_html(req)}<div class=box>{clients_mod.from_html(req)}<br>{what}</div>"
                                 f"{details_mod.html(broker.details_view(req))}<p><small>{note}</small></p>")
            _page(self, 200, f"""
<h1>{'Guidance proposal' if req.mode == 'guidance' else 'Secret request'}</h1>
<p><b>{credlinks_mod.links(req.names)}</b></p>
{aliases_mod.note_html(req.aliases_used)}
{_facts_html(req)}
{adv}
<p><small>Expires in {int(req.expires - time.time())}s</small></p>
<form method=post id=f>
<input type=hidden name=csrf value='{self._tok(user)}'>
{_approve_actions(broker, req)}
</form>
<p id=w hidden>Working...</p>""", script=_WORKING_JS + proposals_mod.JS + rulesprop_mod.JS + proposals_mod.JS_INIT + rulesprop_mod.JS_INIT)

        def _push_post(self, path, form, user):
            peer, fwd = self._ip, self._fwd()
            if broker.push is None:
                return self._json(404, {"ok": False})
            if path == "/push/subscribe":
                try:
                    sid = broker.push.add(user, form.get("endpoint", [""])[0],
                                          form.get("p256dh", [""])[0], form.get("auth", [""])[0],
                                          self.headers.get("User-Agent", ""))
                except ValueError as e:
                    broker.log("push_refused", user=user, reason=str(e)[:80], peer=peer,
                               client_ip=fwd)
                    return self._json(400, {"ok": False, "error": str(e)[:80]})
                broker.log("push_subscribed", user=user, device=sid, peer=peer, client_ip=fwd)
                return self._json(200, {"ok": True})
            if path == "/push/revoke":
                gone = broker.push.remove(form.get("id", [""])[0])
                broker.log("push_revoked", user=user, device=form.get("id", [""])[0][:16],
                           removed=gone, peer=peer, client_ip=fwd)
                return self._redirect("/settings?note=push_removed")
            if path == "/push/test":
                # with receipts: a device whose worker answers is confirmed (and from then on watched), but a
                # test push is never sent twice
                ok, errors = broker.push.send_all({"title": "Test notification",
                                                   "body": "Push notifications work on this device.",
                                                   "tag": "test"},
                                                  receipts={"rid": None, "tag": "test", "resend": False})
                broker.log("push_test", user=user, delivered=ok, errors=errors[:3], peer=peer,
                           client_ip=fwd)
                return self._redirect("/settings?note=" + ("push_test_ok" if ok else "push_failed"))
            return self._json(404, {"ok": False})

        _ce_state = {}

        def _client_event(self, user):
            peer, fwd = self._ip, self._fwd()
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = -1
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if (self.headers.get("X-Requested-With") != "asb" or ctype != "application/json"
                    or not self._origin_strict()):
                self.close_connection = True
                return self._json(403, {"ok": False})
            if n < 0 or n > 2048:
                self.close_connection = True
                return self._json(413, {"ok": False})
            raw = self.rfile.read(n)
            try:
                ev = sanitize_client_event(json.loads(raw.decode("utf-8")))
            except (ValueError, UnicodeDecodeError):
                ev = None
            if ev is None:
                return self._json(400, {"ok": False})
            now = time.time()
            with _CE_LOCK:
                st = self._ce_state.get(user)
                if st is None:
                    Broker.rate_map_make_room(self._ce_state, now)   # full: evict oldest
                    st = self._ce_state[user] = {"t": now, "n": 0, "drop": 0}
                if now - st["t"] >= 60:
                    prev = st["drop"]
                    st.update(t=now, n=0, drop=0)
                    if prev > 1:
                        broker.log("client_event_dropped", user=user, dropped=prev,
                                   limit_per_min=_CE_LIMIT, final=True, peer=peer, client_ip=fwd)
                st["n"] += 1
                over = st["n"] > _CE_LIMIT
                if over:
                    st["drop"] += 1
                    first = st["drop"] == 1
            if over:
                if first:
                    broker.log("client_event_dropped", user=user, dropped=1,
                               limit_per_min=_CE_LIMIT, peer=peer, client_ip=fwd)
            else:
                broker.log("client_event", user=user, peer=peer, client_ip=fwd, **ev)
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _presence(self, user):
            """POST /presence {"v": bool, "tab": "<id>", "shown"?: [request ids]}: the page is (not) visible,
            and which pending request cards it shows (its display ack, see Broker.display_ack). Same guard
            as /push/event; only this SSO listener can reach it, never the client API."""
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = -1
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if (self.headers.get("X-Requested-With") != "asb" or ctype != "application/json"
                    or not self._origin_strict()):
                self.close_connection = True
                return self._json(403, {"ok": False})
            if n < 0 or n > 2048:
                self.close_connection = True
                return self._json(413, {"ok": False})
            try:
                body = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError):
                body = None
            tab = body.get("tab", "") if isinstance(body, dict) else None
            shown = body.get("shown", []) if isinstance(body, dict) else None
            if (not isinstance(body, dict) or not isinstance(body.get("v"), bool)
                    or not isinstance(tab, str) or (tab and not presence_mod.TAB_RE.fullmatch(tab))
                    or tab.startswith(presence_mod.APP_TAB_PREFIX)      # the approver apps' tabs
                    or not isinstance(shown, list) or len(shown) > 20
                    or not all(isinstance(x, str) and 0 < len(x) <= 64 for x in shown)):
                return self._json(400, {"ok": False})
            if not broker.presence_cfg["enabled"]:
                self.send_response(204)         # nothing is held: accept and ignore
                self.send_header("Cache-Control", "no-store")
                return self.end_headers()
            if not broker.presence_beat(user, body["v"], tab, self._ip):
                return self._json(429, {"ok": False})
            if body["v"] and shown:
                broker.page_shown(user, tab, shown)
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _push_decide(self, user):
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = -1
            if (self.headers.get("X-Requested-With") != "asb" or ctype != "application/json"
                    or not self._origin_strict()):
                self.close_connection = True
                broker.log("push_decide_refused", user=user, peer=self._ip,
                           client_ip=self._fwd(), status=403, reason="guard")
                return self._json(403, {"ok": False})
            if n < 0 or n > 2048:
                self.close_connection = True
                return self._json(413, {"ok": False})
            try:
                body = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError):
                body = None
            if (not isinstance(body, dict) or body.get("decision") not in ("approve", "deny", "grant")
                    or not isinstance(body.get("token"), str) or not body["token"]
                    or not isinstance(body.get("rid", ""), str)):
                return self._json(400, {"ok": False})
            code, _ = broker.decide_push(body.get("rid") or None, body["token"],
                                         body["decision"] == "approve", user,
                                         self._ip, self._fwd(), grant=body["decision"] == "grant")
            if code == 200:
                return self._json(200, {"ok": True, "decision": body["decision"]})
            return self._json(code, {"ok": False})

        def _push_receipt(self):
            """POST /push/receipt {"r": "<receipt code>", "k": "push"|"show"}: a service worker got (or showed) a
            push. The code is the credential: it was minted for that push and that device, so this needs no SSO
            identity (it never reads the identity header), and a sign-in proxy may let this one path through
            without it. Same peer, origin and header guards as /presence; at most RECEIPT_BODY_MAX bytes, read
            within RECEIPT_READ_S; the answer is 204 whether or not the code was known, so it tells a caller
            nothing. `k` is informational: both kinds confirm alike. A receipt that carried no Cookie proves the
            path is open without a sign-in, which is what arms the device's watchdog (`PushStore.confirm`)."""
            if not broker.peer_trusted(self.client_address[0]):
                self.close_connection = True
                return self._json(403, {"ok": False})
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                n = -1
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if (self.headers.get("X-Requested-With") != "asb" or ctype != "application/json"
                    or not self._origin_strict()):
                self.close_connection = True
                return self._json(403, {"ok": False})
            if self.headers.get("Transfer-Encoding") or n < 0:
                self.close_connection = True
                return self._json(411, {"ok": False})
            if n > RECEIPT_BODY_MAX:
                self.close_connection = True
                return self._json(413, {"ok": False})
            try:
                self.connection.settimeout(RECEIPT_READ_S)     # a body that never comes cannot hold a thread
                raw = self.rfile.read(n)
            except OSError:         # socket.timeout included
                self.close_connection = True
                return None
            if len(raw) != n:
                self.close_connection = True
                return self._json(400, {"ok": False})
            try:
                body = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError):
                body = None
            if not isinstance(body, dict) or not isinstance(body.get("r"), str) or body.get("k") not in ("push", "show"):
                return self._json(400, {"ok": False})
            if broker.push is not None:
                # the code first: a real receipt is never counted, so junk cannot crowd it out
                if not broker.push.confirm(body["r"], arm=not self.headers.get("Cookie")):
                    broker.receipt_unknown(self._ip)
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _canonical_ok(self):
            """Refuse (400) a request whose raw path is not in canonical form (`..`/`.` segments, `//`, percent
            escapes, characters no route uses). A proxy that normalises a path before matching an
            unauthenticated exception (see /push/receipt) then forwards the raw one cannot turn a spelling it
            let through into a request for another route."""
            if _canonical_path(self.path):
                return True
            self.close_connection = True
            self._json(400, {"ok": False})
            return False

        def do_POST(self):
            if not self._canonical_ok():
                return
            if self.path.split("?", 1)[0] == "/push/receipt":
                return self._push_receipt()
            user = self._user()
            if user is None:
                return
            credlinks_mod.use(broker.linkable_names())
            if self.path.split("?")[0].rstrip("/") == "/push/event":
                return self._client_event(user)
            if self.path.split("?")[0].rstrip("/") == "/presence":
                return self._presence(user)
            if self.path.split("?")[0].rstrip("/") == "/push/decide":
                return self._push_decide(user)
            path = self.path.split("?")[0].rstrip("/")
            # a guidance form can hold 2000 characters of percent-encoded text
            limit = {"/policies/guidance": 40000, "/policies/guidance/suggest": 40000, "/policies/ssh_hosts": sshhosts_mod.FORM_LIMIT,
                     "/credential": credreq_mod.FORM_LIMIT, "/policies/machines/import": MACHINES_FORM_LIMIT}.get(path, 8192)
            cred_edit = path.startswith("/credentials/")
            if cred_edit:
                limit = crededitor_mod.FORM_LIMIT
            if (int(self.headers.get("Content-Length", 0)) > limit
                    and (cred_edit or path in ("/policies/guidance", "/policies/guidance/suggest",
                                               "/policies/ssh_hosts", "/credential", "/policies/machines/import"))):
                return _page(self, 413, "<h1>Too large</h1>")
            form = urllib.parse.parse_qs(
                self.rfile.read(min(int(self.headers.get("Content-Length", 0)), limit)).decode())
            link = path.startswith("/a/") and not broker.dest_guard.allow_loopback   # the notification link page
            if (link or cred_edit or path in ("/decide", "/credential", "/request/retry", "/policies", "/policies/guidance", "/policies/guidance/suggest", "/policies/ssh_hosts", "/grants/revoke", "/grants/revoke_all",
                        "/enroll/decide", "/clients/rename", "/clients/revoke", "/clients/remove", "/clients/disable",
                        "/clients/enable", "/clients/admin_read", "/sessions/revoke",
                        "/policies/ssh_rules/add", "/policies/ssh_rules/revoke", "/policies/auto_rules/add",
                        "/policies/auto_rules/revoke", "/policies/exec_readonly/remove", "/policies/ws_allow",
                        "/policies/servers/remove", "/policies/machines/save", "/policies/machines/remove",
                        "/policies/machines/import", "/policies/machines/apply", "/policies/machines/discard",
                        "/push/subscribe",
                        "/push/revoke", "/push/test", "/plans/decide", "/plans/revoke", "/yolo/on", "/yolo/off")) and not (
                    self._csrf_ok(user, form.get("csrf", [""])[0]) and (not link or bool(self.headers.get("Origin")))):
                broker.log("csrf_refused", path=path, peer=self._ip,
                           client_ip=self._fwd(), origin=(self.headers.get("Origin") or "")[:80],
                           fetch_site=self.headers.get("Sec-Fetch-Site"))
                return _page(self, 403, "<h1>Forbidden</h1><p>Reload the page and try again.</p>")
            if path.startswith("/push/"):
                return self._push_post(path, form, user)
            if path.startswith("/policies/machines/"):
                return self._machines_post(path, form, user)
            if path in ("/yolo/on", "/yolo/off"):
                return self._yolo_post(path, form, user)
            if cred_edit:
                return self._credentials_post(path, form, user)
            if path == "/credential":
                return self._credential_post(user, form)
            if path in ("/plans/decide", "/plans/revoke"):
                return self._plans_post(path, form, user)
            if path.startswith("/clients/") or path == "/enroll/decide":
                return self._clients_post(path, form, user)
            if path == "/sessions/revoke":
                done = broker.revoke_session(form.get("pid", [""])[0][:16], user, self._ip,
                                             self._fwd())
                return self._redirect("/clients?note=" + ("sesrevoked" if done else "sesgone"))
            if path == "/decide":
                rid = form.get("id", [""])[0]
                decision = form.get("decision", [""])[0]
                r = broker._by_id.get(rid)
                rule = sshrules_mod.parse_decision(decision, form)
                exec_host = _exec_host_choice(decision)
                parsed = (("approve", False, None) if rule or exec_host else _parse_decision(decision))
                if parsed is None or r is None or rule is False:
                    return self._redirect("/?note=stale")
                code, done = broker.decide_via(
                    "dashboard", rid, parsed[0], user, always=parsed[1], grant_minutes=parsed[2],
                    grant_kind=_grant_kind(decision, form) if parsed[2] is not None else None,
                    always_kind=_always_kind(decision),
                    exec_host=exec_host, confirm_replace=form.get("confirm_replace", [""])[0] == "1",
                    ssh_rule=rule, apply=_apply_set(form), proposal=_proposal_opts(form), rule_scope=_decision_scope(decision, form),
                    session_limits=_session_limits(form, r),
                    peer=self._ip, client_ip=self._fwd())
                if done is None:
                    return self._redirect("/?note=" + ("bad" if code == 400 else
                                                       "norule" if code in (403, 409) else "stale"))
                named = broker.apply_server_name(done, _server_name_choice(form), user, "dashboard")
                tag = ("denied" if decision == "deny" else
                       "gapplied" if done.mode in ("guidance", "rules") else
                       "sshrule" if done.ssh_rule in ("created", "exists") else
                       "always" if done.always in ("applied", "exists") else
                       "grant" if parsed[2] is not None else "approved")
                if tag == "gapplied":
                    tag += f"&n={len(done.apply or ())}"
                if named:
                    tag += f"&sname={named}"
                return self._redirect(f"/?note={tag}")
            if path == "/request/retry":
                code, n = broker.retry_proposal(form.get("id", [""])[0][:64], user, "dashboard",
                                                self._ip, self._fwd())
                return self._redirect("/?note=" + ("gretry" if code == 202 else
                                                   "gbusy" if code == 409 else "gstale"))
            if path == "/grants/revoke_all":
                cid = form.get("client", [""])[0][:64] or None          # none: every grant, for every client
                n = broker.revoke_all_grants(user, self._ip, self._fwd(), client=cid)
                if form.get("back", [""])[0] == "clients":
                    return self._redirect("/clients?note=" + ("grantsrevoked" if n else "rulegone"))
                return self._policies_page(user, f"<p>{n} timed grant{'' if n == 1 else 's'} revoked.</p>")
            if path == "/grants/revoke":
                gid = form.get("grant", [""])[0][:16]
                done = broker.revoke_grant(gid, user, self._ip, self._fwd())
                if form.get("back", [""])[0] == "clients":     # the Clients tab's rules dialog
                    return self._redirect("/clients?note=" + {True: "rulerevoked", False: "rulegone"}.get(done, "rulefail"))
                note = ("<p>" + ("Standing approval revoked" if done else
                                 "That standing approval is no longer active" if done is False else
                                 "Could not revoke the standing approval") + ".</p>")
                back = form.get("back", [""])[0]
                if back in cfg["secrets"]:              # an existing credential's page; anything else: the tab
                    return self._credential_policies(user, back, note, status=500 if done is None else 200)
                return self._policies_page(user, note, status=500 if done is None else 200)
            if path == "/policies/ssh_rules/revoke":
                name, rid = form.get("secret", [""])[0], form.get("rule", [""])[0][:16]
                if name not in cfg["secrets"] or not cfg["secrets"][name].get("ssh"):
                    return _page(self, 400, "<h1>Bad request</h1>")
                res = broker.revoke_ssh_rule(name, rid, user, self._ip, self._fwd())
                if form.get("back", [""])[0] == "clients":
                    return self._redirect("/clients?note=" + {"revoked": "rulerevoked", "missing": "rulegone"}.get(res, "rulefail"))
                msg = {"revoked": "SSH rule revoked", "missing": "That SSH rule no longer exists",
                       "failed": "Could not revoke the SSH rule"}[res]
                return self._credential_policies(user, name, f"<p>{msg}: {html.escape(name)}</p>",
                                                 status=500 if res == "failed" else 200)
            if path == "/policies/ssh_rules/add":
                name = form.get("secret", [""])[0]
                if name not in cfg["secrets"] or not cfg["secrets"][name].get("ssh"):
                    return _page(self, 400, "<h1>Bad request</h1>")
                one = lambda k: form.get(k, [""])[0]  # noqa: E731
                res = broker.add_ssh_rule(name, one("host") or one("fp"), one("account"), one("expires"),
                                          one("confirm") == "1", user, self._ip, self._fwd(),
                                          client=one("client") or clients_mod.ANY)
                if res["status"] in ("created", "exists"):
                    return self._credential_policies(
                        user, name, f"<p>{'SSH rule added' if res['status'] == 'created' else res['message']}: "
                                    f"{html.escape(name)}</p>")
                return self._credential_policies(
                    user, name, f"<p>Could not add the SSH rule: {html.escape(name)}</p>",
                    status=400 if res["status"] == "refused" else 500, ssh_rules={"error": res["message"]})
            if path == "/policies/servers/remove":
                done = broker.servers.remove(form.get("fp", [""])[0][:60], form.get("server_name", [""])[0][:260],
                                             user)
                return self._policies_page(user, "<p>Server name removed.</p>" if done else
                                           "<p>That server name is no longer saved.</p>")
            if path == "/policies/exec_readonly/remove":
                name, entry = form.get("secret", [""])[0], form.get("entry", [""])[0][:300]
                if name not in cfg["secrets"]:
                    return _page(self, 400, "<h1>Bad request</h1>")
                res = broker.remove_exec_readonly(entry, user, self._ip, self._fwd())
                msg = {"removed": "Read-only command removed", "missing": "That entry is no longer stored",
                       "failed": "Could not remove the entry"}[res]
                return self._credential_policies(user, name, f"<p>{msg}.</p>", status=500 if res == "failed" else 200)
            if path == "/policies/auto_rules/revoke":
                name, rid = form.get("secret", [""])[0], form.get("rule", [""])[0][:16]
                if name not in cfg["secrets"]:
                    return _page(self, 400, "<h1>Bad request</h1>")
                res = broker.revoke_auto_rule(name, rid, user, self._ip, self._fwd())
                if form.get("back", [""])[0] == "clients":
                    return self._redirect("/clients?note=" + {"revoked": "rulerevoked", "missing": "rulegone"}.get(res, "rulefail"))
                msg = {"revoked": "Auto-approve rule revoked", "missing": "That rule no longer exists",
                       "failed": "Could not revoke the rule"}[res]
                return self._credential_policies(user, name, f"<p>{msg}: {html.escape(name)}</p>",
                                                 status=500 if res == "failed" else 200)
            if path == "/policies/auto_rules/add":
                name = form.get("secret", [""])[0]
                if name not in cfg["secrets"]:
                    return _page(self, 400, "<h1>Bad request</h1>")
                one = lambda k: form.get(k, [""])[0]  # noqa: E731
                fields = uirules_mod.fields_from_form(form)
                try:
                    res = broker.add_auto_rule(name, fields, one("expires"), one("confirm") == "1", user,
                                               self._ip, self._fwd())
                except ValueError:          # an exec rule for a non-ssh credential, or any other kind for an ssh key
                    return _page(self, 400, "<h1>Bad request</h1>")
                if res["status"] == "created":
                    return self._credential_policies(user, name,
                                                     f"<p>Auto-approve rule added: {html.escape(name)}</p>")
                return self._credential_policies(
                    user, name, f"<p>Could not add the rule: {html.escape(name)}</p>",
                    status=400 if res["status"] == "refused" else 500, auto_rules={"error": res["message"]})
            if path == "/policies/ws_allow":
                name = form.get("secret", [""])[0]
                if name not in cfg["secrets"]:
                    return _page(self, 400, "<h1>Bad request</h1>")
                one = lambda k: form.get(k, [""])[0]  # noqa: E731
                types = [t.strip() for t in one("types").replace("\r", "").split("\n") if t.strip()]
                res = broker.ws_allow_change(name, one("op"), types, user, confirm=one("confirm") == "1",
                                             peer=self._ip, client_ip=self._fwd())
                if res["status"] in ("saved", "unchanged"):
                    msg = "WebSocket allow list saved" if res["status"] == "saved" else "WebSocket allow list unchanged"
                    return self._credential_policies(user, name, f"<p>{msg}: {html.escape(name)}</p>")
                code = {"conflict": 409, "failed": 500}.get(res["status"], 400)
                return self._credential_policies(
                    user, name, f"<p>Could not change the WebSocket allow list: {html.escape(name)}</p>", status=code,
                    ws_allow={"error": res["message"]})
            if path == "/policies/ssh_hosts":
                name = form.get("secret", [""])[0]
                if name not in cfg["secrets"]:
                    return _page(self, 400, "<h1>Bad request</h1>")
                one = lambda k: form.get(k, [""])[0]  # noqa: E731
                res = broker.set_ssh_hosts(
                    name, one("known_hosts"), one("allowed_hosts"), one("allow_forwarded") == "1", user,
                    confirm_weaken=one("confirm_weaken") == "1", save_anyway=one("save_anyway") == "1",
                    peer=self._ip, client_ip=self._fwd())
                if res["status"] in ("saved", "unchanged"):
                    msg = ("SSH host policy saved" if res["status"] == "saved" else "SSH host policy unchanged")
                    note = f"<p>{msg}: {html.escape(name)}</p>"
                    if res["status"] == "saved" and res["enforcing"]:
                        note += ("<p><small class=muted>Enforcement is on: unbound clients (old OpenSSH, git "
                                 "commit signing) will be refused for this key.</small></p>")
                    return self._credential_policies(user, name, note)
                st = {"open": True, "error": res["message"], "known": one("known_hosts"),
                      "allowed": one("allowed_hosts"), "fwd": one("allow_forwarded") == "1",
                      "need_confirm": res.get("need_confirm"), "need_anyway": res.get("need_anyway")}
                return self._credential_policies(
                    user, name, f"<p>Could not save the SSH host policy: {html.escape(name)}</p>",
                    status=400 if res["status"] == "refused" else 500, ssh_hosts=st)
            if path == "/policies/guidance/suggest":
                name = form.get("name", [""])[0]
                if name not in cfg["secrets"]:
                    return _page(self, 400, "<h1>Bad request</h1>")
                res = broker.suggest_guidance(name, user, self._ip, self._fwd())
                code = {"ok": 200, "failed": 500, "rate_limited": 429}.get(res["status"], 400)
                if "application/json" in (self.headers.get("Accept") or ""):
                    return self._json(code, {k: res[k] for k in ("draft", "length", "non_ascii", "flags",
                                                                  "default_high", "model", "notes") if k in res}
                                      | ({} if res["status"] == "ok" else {"error": res["message"],
                                                                             "reason": res["reason"]}))
                note = ("<p>Draft below: not saved. Edit it, then press Save.</p>" if code == 200 else
                        f"<p class=err>{html.escape(res['message'])}</p>")
                return self._credential_policies(user, name, note, status=code, guidance_draft=res)
            if path == "/policies/guidance":
                name = form.get("name", [""])[0]
                if name not in cfg["secrets"]:
                    return _page(self, 400, "<h1>Bad request</h1>")
                text = form.get("guidance", [""])[0]
                done = broker.set_guidance(name, text, user, self._ip, self._fwd())
                why = ""
                if not done:
                    try:
                        guidance_mod.validate_text(text)
                    except ValueError as e:
                        why = f" ({html.escape(str(e))})"
                return self._credential_policies(
                    user, name, f"<p>{'Guidance saved' if done else 'Could not save guidance'}: "
                                f"{html.escape(name)}{why}</p>", status=200 if done or not why else 400)
            if self.path.split("?")[0].rstrip("/") == "/policies":
                name = form.get("name", [""])[0]
                # this page can only *tighten*: granting happens in the context of a request
                if form.get("approval", [""])[0] != "prompt" or name not in cfg["secrets"]:
                    return _page(self, 400, "<h1>Bad request</h1>")
                done = broker.set_approval(name, "prompt", user, self._ip, self._fwd())
                return self._credential_policies(
                    user, name, f"<p>{'Updated' if done else 'Could not update'}: {html.escape(name)}</p>")
            nonce = self._nonce()
            decision = form.get("decision", [""])[0]
            rule = sshrules_mod.parse_decision(decision, form)
            exec_host = _exec_host_choice(decision)
            parsed = (("approve", False, None) if rule or exec_host else _parse_decision(decision))
            if nonce and parsed is None and decision.startswith("approve") and rule is not False:   # (False: a bad SSH rule, 404)
                # an approve value no current card sends (an older kind or a forged one): refused, never read as Deny
                return _page(self, 400, "<h1>That choice is not available</h1><p>Go back and use one of the "
                             "buttons on the card. The request is still waiting.</p>")
            parsed = parsed or ("deny", False, None)
            approve = parsed[0] == "approve"
            code, req = (broker.decide_via("link", None, parsed[0], user, nonce=nonce,
                                           always=parsed[1], grant_minutes=parsed[2],
                                           grant_kind=_grant_kind(decision, form) if parsed[2] is not None else None,
                                           always_kind=_always_kind(decision),
                                           ssh_rule=rule or None, apply=_apply_set(form), proposal=_proposal_opts(form),
                                           exec_host=exec_host, confirm_replace=form.get("confirm_replace", [""])[0] == "1",
                                           rule_scope=_decision_scope(decision, form),
                                           session_limits=_session_limits(form, broker._by_nonce.get(nonce)),
                                           peer=self._ip, client_ip=self._fwd())
                         if nonce and rule is not False else (404, None))
            held = broker._by_nonce.get(nonce) if nonce else None
            if code == 400 and held is not None and held.mode == "credential":
                return _page(self, 400, "<h1>Enter the value on the credential page</h1>"
                             "<p>A credential request can only be approved by typing the value into its "
                             "form. The request is still waiting.</p>")
            if code in (400, 409) and held is not None and held.mode == "plan":
                return _page(self, 400, "<h1>Use the plan page</h1><p>A plan is approved only on its own "
                             "page, with a chosen duration. The plan is still waiting.</p>")
            if code == 400 and held is not None and held.mode in ("guidance", "rules"):
                return _page(self, 400, "<h1>Nothing selected</h1>"
                             "<p>Go back, tick at least one entry to apply (or press Deny all). "
                             "The proposal is still waiting.</p>")
            if code == 400 and held is not None and held.mode == "exec":
                return _page(self, 400, "<h1>That choice is not available</h1><p>Go back and use one of the buttons "
                             "on the card. The request is still waiting.</p>")
            if code == 400:
                return _page(self, 400, "<h1>That duration is not available</h1>"
                             "<p>Go back and pick one of the offered options.</p>")
            if code in (403, 409) and req is None:
                return _page(self, 409, "<h1>No standing rule was created</h1>"
                             "<p>This request cannot be approved for a standing rule (see the audit log). "
                             "It is still waiting: go back and approve it normally.</p>")
            if req is None:
                return _page(self, 404, "<h1>Request not found or already handled</h1>")
            named = broker.apply_server_name(req, _server_name_choice(form), user, "link")
            named = _SNAME_NOTES.get(named, "")
            granted = (f"<p>Always: {html.escape(req.always_grant)}. Revoke it on {_revoke_where(req.names)}.</p>"
                       if approve and req.always_grant else "")
            if req.mode == "session":
                note = granted
                if not granted and approve and req.always in ("applied", "exists"):
                    note = (f"<p>Later sessions like this one open without asking (rule "
                            f"<b>{html.escape(req.session_rule_name or '')}</b>). Revoke it on "
                            f"{_revoke_where(req.names)}.</p>")
                elif not granted and approve and req.always:
                    note = f"<p><small>Always {html.escape(req.always)}.</small></p>"
                return _page(self, 200, "<h1>Denied</h1>" if not approve else
                             "<h1>Session approved</h1><p>The clock started now and cannot be extended. "
                             "Revoke it any time on the <a href='/clients'>Clients</a> tab.</p>" + note)
            if req.mode == "rules":
                return _page(self, 200, "<h1>Denied</h1><p>Nothing was changed.</p>" if not approve else
                             f"<h1>Applying the selected entries</h1><p>Applying {len(req.apply or ())} "
                             f"entr{'y' if len(req.apply or ()) == 1 else 'ies'}... Entries you did not tick were "
                             "denied. Applied rules show on each credential's Policies page. You can close this "
                             "page.</p>")
            if req.mode == "ws_message":
                note = granted
                if not granted and approve and req.always in ("applied", "exists"):
                    note = (f"<p><code>{html.escape(req.spec['type'])}</code> is on the allow list now: later messages "
                            f"of that type are sent without asking. Remove it on {_revoke_where(req.names)}.</p>")
                elif not granted and approve and req.always:
                    note = f"<p><small>Always {html.escape(req.always)}.</small></p>"
                return _page(self, 200, "<h1>Denied</h1><p>The message was not sent.</p>" if not approve else
                             "<h1>Message approved</h1><p>It is being sent on the agent's session.</p>" + note)
            if req.mode == "guidance":
                return _page(self, 200, "<h1>Denied</h1><p>Nothing was changed.</p>" if not approve else
                             f"<h1>Applying the selected guidance</h1><p>Applying {len(req.apply or ())} "
                             f"entr{'y' if len(req.apply or ()) == 1 else 'ies'}... It runs in the background "
                             "(vault writes are spaced and retried if the vault is busy). Entries you did not "
                             "tick were denied. You can close this page.</p>")
            if not approve:
                return _page(self, 200, "<h1>Denied</h1>" + named)
            extra = named + granted
            if not granted and req.always in ("applied", "exists"):
                what = standing_mod.scope_phrase(req.mode, grants_mod.scope_for(req.mode, req.spec))
                extra += (f"<p>Always allow saved for <b>{credlinks_mod.link(req.names[0], tab='policies')}</b> ({html.escape(what)}). "
                         f"Revoke it on {_revoke_where(req.names)}.</p>")
            elif not granted and req.always:
                extra += f"<p><small>Always allow {html.escape(req.always)}.</small></p>"
            if req.ssh_rule in ("created", "exists"):
                extra += ("<p>Always approved for this account on this server with this key. Revoke it on "
                          f"{_revoke_where(req.names)}.</p>")
            elif req.ssh_rule:
                extra += "<p><small>The standing rule was not created; this request was approved once.</small></p>"
            if parsed[2] is not None:
                extra += (f"<p>Further requests for <b>{credlinks_mod.links(req.names, tab='policies')}</b> are "
                          f"approved for {parsed[2]} minutes (same secrets only). Revoke it on "
                          f"{_revoke_where(req.names)}.</p>")
            _page(self, 200, "<h1>Approved</h1><p>Releasing now. You can close this page.</p>" + extra)

    return H


def serve(broker, client_addr, approval_addr):
    c = ThreadingHTTPServer(client_addr, client_handler(broker))
    a = ThreadingHTTPServer(approval_addr, approval_handler(broker))
    broker.dest_guard.register_ports(c.server_address[1], a.server_address[1])   # what is really bound
    for s in (c, a):
        s.daemon_threads = True
        threading.Thread(target=s.serve_forever, daemon=True).start()
    for leaf in notify_mod.leaves(broker.notifier):
        if getattr(leaf, "actions_enabled", False) is True and hasattr(leaf, "start_polling"):
            leaf.start_polling(broker.telegram_tap,
                               lambda label: broker.log("telegram_poll_error", error=label))
    return c, a
