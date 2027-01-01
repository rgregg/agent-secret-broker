# Proposal: read-only admin access for agents (`asb admin`, `/v1/admin/*`)

Status: **proposal, not built.** Waiting for Ryan's review. Nothing here is implemented.

Ryan's decision on item 362: "We need a read-only administrative access to asb for agents, so that you can find
information you need to maintain and improve the product, without creating new security risks or being able to work
around human approval."

Revisions 2 and 3 follow two read-only reviews by antigravity (agy). Their findings are folded in and listed under
"Review changes" at the end.

## Problem

An agent that maintains the broker cannot answer basic operational questions from its own client:

- "Which machines run asb, and which need the 1.4 upgrade?" The Clients tab has the answer (`ClientStore.rows()` in
  `secret_broker/clients.py`, rendered by `clientspage.section()`), but no route a client key can call reads it.
- "Is push delivery failing?", "How often do requests fail, and why?", "Which credentials are pinned to a
  certificate that is about to change?": these are on the approval site or in the full audit log, which only the
  human sees.

What an agent can read today with its client key:

| Route | What it gives |
|---|---|
| `GET /v1/status` | build sha and time, uptime, catalog counts, backend type and ok, notifier *types*, features (including `auto_approve_max`, see "Existing leak"), client-list file state |
| `GET /v1/secrets[?host=]` | credential names, `{{VAR}}` names, allowed hosts, an ssh key's public key |
| `GET /v1/machines` | the machine-names map |
| `GET /v1/audit`, `/v1/audit/verify` | its **own** events only, through `audit_api.WHITELIST`; policy and approver events are `HIDDEN` |
| `GET /v1/requests/<id>`, `/v1/sessions/<id>`, plan routes | its own requests, sessions and plans |

Everything else is on the approval listener, behind the sign-in proxy, the identity header and CSRF.

## Goals

- A maintenance agent can read a fixed set of **operational views**: the client inventory, broker health and a
  config summary, credential metadata, delivery health, audit failure rates across clients, and whether requests are
  being left unanswered.
- Nothing in any view helps an agent get a request approved more easily, pick a credential or shape a request so it
  auto-approves or takes a weaker path, or time a request for when nobody is looking.
- No secret value, secret hash, token or approval-capable identifier is ever in a view.
- The role can only read. It cannot approve, deny, change policy, store, enroll, rename, revoke or grant. This is
  enforced by the route and by what the view code can reach, not only by the CLI.
- Only the human turns the role on, per client, for a bounded time, and every read is audited as its own event.

## Non-goals

- Any write, even a "safe" one. Agents already have proposal paths (`/v1/machines/propose`, rules and guidance
  proposals) that go through the normal approval flow.
- The human history page, request details, URLs, argv or bodies of *other* clients' requests.
- Replacing the human's admin pages. Clients, Policies, Settings and History stay the authority.
- Live operational telemetry. Every view that could track the approver is delayed and bucketed by design. An agent
  debugging something *right now* uses its own `/v1/audit`.
- Remote access to `clients.json`, `audit.jsonl` or the data volume.

## Threat model

Assume the agent holding the admin-read role is compromised or prompt-injected. It reads every view, as often as the
limiter allows, and combines views. It tries to:

- (a) get a request approved without a human, or through a weaker path (Always approval, timed grant, auto or SSH
  rule, plan, YOLO, `approval: allow`, the auto-approve ceiling);
- (b) impersonate or target another client, or phish the human;
- (c) learn when the human is away or unreachable, so a prompt is more likely to be rubber-stamped, missed or expire;
- (d) map the network for lateral movement.

The design answers (a) and (c) by leaving policy, risk and presence out of every view **and out of every combination
of views**: counts that could be subtracted from each other to recover a hidden event are not shown at a granularity
where that works. It answers (b) by leaving out every authenticator, id and human identity, and (d) by scoping,
expiring, rate limiting and surfacing the role (see "Network map risk").

## Cross-cutting rules

- **Allowlists as data.** `admin_api.VIEWS = {view: {field: (source, kind)}}`, like `audit_api.WHITELIST`. A field not
  in the table is dropped. Every view, including `features`, is an allowlist: nothing is built as "a broker dict minus
  a denylist".
- **Cleaned values, fixed classes.** Strings are printable ASCII and capped; times are ISO-8601 UTC. No free text from
  an audit record ever reaches a view. A reason or error is mapped to a class from a fixed table first, and a record
  whose text is not in the table is **not counted at all** (deny by default, not an `other` bucket). Many `rejected`
  reasons are built with `httpcheck.clip(e)` from text that names hosts, credentials, placeholders, OAuth2 variable
  roles, denial cooldowns and plan policy, so this rule matters.
- **No number that depends on whether a human was asked.** Notifications go out only for requests a human is asked
  about. Only those requests can be denied, expire, or wait. Any count of such events, set against any count of
  requests (in the same view or another one), tells how many requests skipped the prompt. That is the hidden
  `notified` event, recovered by subtraction. So no view reports a *number* of notifications (sent or failed),
  approvals, denials, expiries, waiting requests or upstream executions. Where such an event matters for
  maintenance, it is reported as a **yes/no per completed day**, or a set of classes, never as a count. A day-level
  yes/no says at most "on that day, at least one request was put to the human". That is true on almost every day,
  and it cannot be tied to a credential, a client or a time of day.
- **Nothing live in views 4 to 6.** They cover **completed UTC days** only. Live values appear only in views 1 to 3,
  and only for things that human actions do not move within minutes: the client inventory, the broker's build and
  backend health, and credential metadata.
- **Rows are lists.** Client names are not unique across active and revoked rows (`ClientStore.name_in_use` ignores
  revoked rows), so rows are lists with `state`, never maps keyed by name.

## The views

Each response carries `view` and `generated_at`. Views with time-series data also carry `through` (the last
completed day).

### 1. Clients: `GET /v1/admin/clients` (`asb admin clients [--outdated]`)

One row per client record, newest first, including disabled and revoked rows, so the inventory is complete.

| Shown | Source | Why |
|---|---|---|
| `name` | record `name` | the handle a human uses |
| `state` | `active` / `disabled` / `revoked` | inventory |
| `version` | `client_version` via `clientver.label()` (`unknown` when not reported) | the upgrade question |
| `outdated` | `clientver.outdated(version, threshold)`: true / false / null | same mark as the Clients tab |
| `threshold` | `clientver.threshold(clients.min_version)` (once, top level) | what "outdated" is measured against |
| `last_seen` | `last_seen`, **rounded down to the hour** (null = never) | liveness, without a per-minute activity trace |
| `last_source` | `last_source` (the peer address of the last authenticated request) | finding the machine (see "Network map risk") |
| `claim_unverified` | `claim` (the unverified `user@host` from `asb enroll`) | finding the machine |
| `created` | `created`, day precision | age |
| `self` | true on the caller's own row | convenience |

Left out:

| Left out | Why |
|---|---|
| `hash` | the SHA-256 of the client secret: an offline guess target, and never needed |
| `id` (`c-xxxxxxxx`) | ids scope rules and grants (`clients.parse_scope`); an agent has no use for another client's id |
| `approved_by`, `revoked_by`, `disabled_by` | human identities |
| `enrolled_from`, `revoked_at`, `disabled_at` | history that correlates with human activity; `state` answers the question |
| `requests` (count) | per-client activity volume |
| per-client overrides (`auto_max`, `never_auto`, `auto_modes`, the ceiling text) and the client's rules | approval policy |
| pending enrollments (name, claim, source, confirmation code) | the code is what the human matches; an agent that saw it could coach a phishing enrollment |
| the admin-read state of any client but the caller | which other agents hold the role is approval context |

### 2. Broker: `GET /v1/admin/broker` (`asb admin broker`)

Health, and a summary of *what is configured*: never where it points, never how strict it is.

| Shown | Source |
|---|---|
| `version`, `build_time`, `started_at`, `uptime_s` | as in `/v1/status` |
| `latest_client_version` | `clientver.expected(...)` |
| `backend`: `type`, `ok` | `backend.kind`, `_backend_ok` |
| `backend.failing_days` | the completed days (last 30) on which the backend failed, each with its set of error classes. Sources: `catalog_error`; `backend_error` (logged only by `warm_backend()`); and `failed` records whose class is `vault` (release-time failures such as `release failed: vault`, which do not clear `_backend_ok`). Days and classes only, no counts, because a count of release failures is a lower bound on released requests |
| `catalog`: `count`, `invalid`, `adopted`, `loaded_at` | `_catalog_stats` (its actual keys) |
| `notify` | the notifier types configured: `ticker`, `telegram`, `webpush`, `apns`, built as `status()` builds them (from `cfg.notify`, or `ticker` for a legacy `ha_url`-only config) |
| `listeners`: `client_port`, `approval_port` | the configured ports. The broker does not track listener thread state, and a client listener that is down cannot answer this call anyway |
| `features` | an explicit allowlist of the boolean flags in `status()["features"]`: `ha_hook`, `ssh`, `webpush_actions`, `guidance_proposals`, `credential_requests`, `sudo`, `exec`, `plans`, `client_enrollment`, `http_sessions.enabled`, `ws_sessions.enabled` |
| `files.clients` | `ok` / `unreadable` / `unsaved`. Only `ClientStore` has these flags today; other stores are added only when they gain them |

Left out:
- `auto_approve_max`, and `timed_grants` (whether grants exist is approval policy).
- Session and ws limits beyond `enabled`: they are already on `/v1/status` and not needed here.
- `allowed_user`, `identity_header`, `approve_base_url`, and the OIDC issuer and `client_id`.
- The vault `server_url`, organization and collection, and every `*_file` path.
- The HA URL and device, the Telegram chat id, web push subscriptions and VAPID keys, and the APNs key id and team.
- `approval_trusted_peers` and `approval_trusted_proxies` (not even their counts), and whether a proxy secret is set.
- `trust_warnings()` and `deprecation_warnings()`: they name approval-listener weaknesses, such as trusting any peer,
  and some carry CIDRs.
- Destination-guard lists, and everything about YOLO.

A maintainer who needs the warnings reads the Settings page.

### 3. Credentials: `GET /v1/admin/credentials[?name=N]` (`asb admin credentials [NAME]`)

Metadata from the catalog (`Broker._entry` output), with the broker's internal secrets left out as in `available()`.
`?name=` takes a current name only: an alias or an internal secret gets the same 404 as an unknown name.

| Shown | Source |
|---|---|
| `name` | catalog key |
| `kind` | derived: `ssh` when `ssh`, `oauth2` when `_oauth2` is set, `websocket` when `_ws` is set, else `http` (the catalog stores no kind field) |
| `vars` | the `{{VAR}}` names (already in `/v1/secrets`) |
| `allowed_hosts` | already in `/v1/secrets` |
| `tls_pins` | the sha256 fingerprints from `tls_fingerprint` (`tlspin.pin_list`), or `[]` |
| `ssh_fingerprint` | `sshkey.fingerprint(sshkey.blob_from_line(ssh_public_key))` (the public key is already in `/v1/secrets`) |

Left out:
- Every value and vault field, and the vault item and field mapping (`_item`, `vars[*].item/field`).
- `approval` (`prompt` / `allow`), `auto_modes`, `standing`, `auto_rules`, `ssh_rules` and `ssh_hosts`.
- Sensitivity and any risk text.
- `guidance` and `guidance_invalid`. An invalid entry is ignored when requests are classified, so its presence says a
  guardrail is off on that credential.
- `aliases`.
- `created`. It is `{"by", "at"}`, and `by` is either the approver's user name or `policy:auto-create`: a human
  identity or approval policy. `_human` is left out for the same reason.
- OAuth2 endpoints and variable roles, and the WebSocket handshake template and origin.
- `credential_bindings()`: which credential has a live grant, Always approval, plan or session is the weaker path
  itself.
- **The TLS mode.** Only the pins are shown. An empty list means either "verify the certificate chain" (the default)
  or `tls_verify: false`, and the view does not say which. Pins are what a maintainer needs: when a device
  certificate is renewed, the agent compares them with `asb fingerprint HOST` and proposes
  `asb update NAME --pin-from HOST`, which a human approves. Saying "verification is off" would tell an attacker
  with a network position which upstreams it can intercept. Any separate flag for that state (an "attention" mark)
  would be the same fact under another name, so there is none; the Credentials tab shows it to the human.

### 4. Delivery: `GET /v1/admin/delivery[?days=N]` (`asb admin delivery [--days N]`)

Today's audit hides delivery events (`notify_failed`, `webpush_send_failed`, `apns_send_failed`,
`telegram_poll_error`, `approver_app_silent` and others), because they tell when the approver can be reached. A send
happens only when a human is asked, so a count of failed sends on a day with a broken transport equals the number of
prompted requests that day. The view therefore carries no counts:

| Shown | Rule |
|---|---|
| per notifier type, per completed day (up to 30): `failing` (true/false) and `classes` (a sorted list of fixed failure classes) | from the new `notify_transport_failed` event (below) and `telegram_poll_error` |

Left out:
- Every count: sends, failures, receipts.
- Subscription and device state. It changes during a send, so it shows live reachability.
- Per-request events: `notified`, `notify_held`, `notify_released`, `notify_display_ack`, `push_confirmed` and
  `push_unconfirmed`.
- Approver-app check-ins, and device names and ids.
- Today.

**Instrumentation needed.** The audit log does not record every transport failure today:
- `notify._deliver` reports only when *all* transports fail, so one failed `ticker` or `telegram` send beside a
  successful one is not logged.
- `notify.build()` returns the transport itself when only one is configured, so `_deliver` is not on that path at
  all.

The build wraps every transport, whether one or many are configured, in a thin adapter that reports a failure
through a callback. `broker.py` logs the callback as `notify_transport_failed` `{type, error_class}`, HIDDEN, with no
request id. It is logged from `broker.py`, as `telegram_poll_error` is, so `notify.py` stays out of the audit
event scan. View 4 reads only this event and `telegram_poll_error`. `webpush_send_failed` and `apns_send_failed` keep
their current meaning and are not counted a second time.

### 5. Audit failure rates: `GET /v1/admin/audit-rates[?days=N]` (`asb admin audit-rates [--days N]`)

Daily aggregates over the whole audit log, all clients, completed days only, up to 30 days. The aim is "what is
failing, for whom, and why", not traffic accounting.

| Shown | Rule |
|---|---|
| `by_client`: rows of `{day, client, requests, failures, failure_classes}` | `requests` counts `requested` events (the client's request volume, whatever path each took). `failures` counts **request ids** (each once, so `failed` plus `http_failed` on one request counts once) whose outcome is a `failed`, `http_failed` or `bad_request` record, or a `rejected` record whose reason is in the fixed validation table. `failure_classes` is `{class: count}` over the same set. `client` is the name |
| `credentials`: rows of `{day, credential, failure_classes, upstream_classes}` | for each catalog credential (current canonical names only; internal secrets and aliases left out), the **set** of failure classes and the **set** of upstream status classes (2xx, 3xx, 4xx, 5xx, refused) seen that day. Sets, no counts, and no client column: a client-by-credential matrix is a map of who uses what |
| `auth`: rows of `{day, client_auth_failed, client_disabled_denied}` | totals only: no peer, no client, no client id |

The fixed validation table maps `rejected` reasons that are plain input errors (malformed URL or host, a host the
credential does not allow, an unknown placeholder, an unknown credential, a body too large, a bad mode) to classes
such as `bad_url`, `host_not_allowed`, `unknown_var`, `unknown_credential`, `too_large` and `bad_request`. Every other
reason is dropped: denial cooldowns (`was denied recently`, `your last rule proposal was denied`), pending and
session caps (they fire only while requests wait for a human), plan policy (`plan: policy`, `plan: client_policy`)
and anything unrecognised.

Left out:
- Any count of `approved`, `denied`, `expired` or `http_executed`, and any count of upstream statuses. Each one
  either happens only to prompted requests or, set against `requests`, leaves a remainder that does. Upstream status
  classes appear per credential as a set, which is what finding "this API started answering 5xx" needs.
- Every `HIDDEN` event, as an event or as a count.
- Plan, session and ws-session *events* as their own rows. Their `requested` calls are part of a client's
  `requests` volume, which does not say which path they took.
- Other clients' `admin_read` and `admin_read_refused` events (a `rate` refusal happens only to a role holder).
- URLs, argv, hosts, approver, channel, peers and ids.

**Cost and robustness.** The broker keeps a daily rollup file beside the audit log:
- It is built by a background thread that reads only the lines added since its last pass. Each pass is bounded by
  `audit_api.MAX_SCAN_LINES` and `INDEX_WINDOW_BYTES`, and never holds `_lock` or `_cfg_lock`.
- It is written atomically (a temporary file, then rename) with mode `0600`.
- It detects rotation or truncation of the audit log (inode change or a smaller size) the way `audit_api` and
  `history` do, and then rebuilds.
- A corrupt or unwritable rollup is rebuilt from the log. While a rebuild runs, or when the broker has no audit
  log (`audit=None`), views 4 and 5 answer `{"available": false}`.
- Tests drive it through a synchronous `rollup.refresh(now)` hook, so completed-day cutoffs work under the fake
  clock.

A request reads only the rollup and never scans the log. A response over 256 KB drops the oldest days first and sets
`truncated: true`, and the JSON stays valid.

### 6. Queue: `GET /v1/admin/queue` (`asb admin queue`)

Whether requests are being left unanswered, as of completed days only. A request waits only when a human is asked,
so a live "waiting" number is a presence monitor: polled every 20 seconds, it shows when the human answers. Even
"waiting over an hour" would say, without putting a card in front of the human, that nobody has answered for an hour.

| Shown | Rule |
|---|---|
| `expired_days` | the completed days (last 7) on which at least one request expired unanswered, all clients and modes together: yes/no per day |
| `stuck_days` | the completed days (last 7) on which at least one request waited more than one hour before it was decided or expired: yes/no per day |
| `proposals_stale` | yes/no: at the start of the current UTC day, at least one machine, guidance or rules proposal had been waiting more than 24 hours |

Left out: every count; every live value, including pending requests, enrollments and proposals now; counts by mode;
the oldest request's age; `deciding` and `running` requests (they include auto-approved and policy releases in
flight); and request ids, names, clients, purposes, URLs and approvers. Enrollments are left out entirely: they
expire after 10 minutes, so any value would be live.

**Reading without side effects.** `Broker.pending()` and `ClientStore.pending()` expire stale entries as they read,
which changes `_by_id`, `_pending` and `_cooldown` and writes `expired` events. The snapshot never calls them. Views 4
to 6 come from the rollup, and the rollup derives `stuck_days` from the timestamps of `requested` and the final event
of each request.

The task asked for pending and expired request *counts*. This view gives day-level yes/no answers instead, by the
rule above. If Ryan wants counts, they need a human-side page, not an agent view (open question 3).

## Never shown, and why

1. **Secret values, and anything that reconstructs one**: values, vault fields, masking state, download tickets,
   OAuth2 tokens and the summary key.
2. **Authenticators**: client secret hashes, enrollment ids and confirmation codes, other clients' session and plan
   ids, approval-link tokens, CSRF tokens, OIDC tokens, sudo tickets, push endpoints, and VAPID and APNs keys.
3. **Approval policy and risk.** This covers:
   - `approval` and `auto_modes`, `auto_approve_max`, and whether timed grants are on;
   - per-client overrides, Always approvals, grants, rules (auto, SSH and exec read-only lists) and other clients'
     plans;
   - YOLO state, and risk verdicts, scores and reasons;
   - guidance and whether it is valid;
   - any split of outcomes by path, or any count from which such a split can be recovered.

   The standing rule of `audit_api` stays as it is: *what the agent can see must not reveal which secrets
   auto-approve, risk verdicts or reasons, or policy, so the agent cannot favor credentials that skip the prompt.*
   An admin-read agent is still an agent that makes requests, so no argument for relaxing this survives the
   compromised-agent model. If a maintenance task needs policy, the human reads the Policies page.
4. **Approver presence and reachability**: which pages are open, devices, app check-ins, whether a notification was
   displayed or held, and any live delivery or queue state. Views 4 to 6 cover completed days only, and nothing that
   depends on whether a human was asked is ever a number.
5. **Approval-site weaknesses**: trust warnings, the trusted peer and proxy configuration, and whether a proxy secret
   is set.
6. **Human identities**: `allowed_user`, approvers, `approved_by` / `revoked_by` / `disabled_by`, and `created.by`.
7. **Other clients' request contents**: URLs, argv, scripts, purposes, and the hosts of each request.
8. **Network topology beyond the inventory**: CIDRs, vault and HA addresses, destination-guard lists, and the server
   directory's SSH host keys.

### Existing leak found while writing this

`GET /v1/status` returns `features.auto_approve_max` to every client. That is the global auto-approve ceiling, which
is approval policy by the rule above. The admin view leaves it out. Bead `agent-secret-broker-89s` proposes dropping
it from `/v1/status` too. `tests/test_e2e.py` asserts it today (near lines 955 and 2970); those tests would change to
assert it is absent. `features.timed_grants` is the same kind of signal and belongs in the same bead.

## Access model

| Option | For | Against |
|---|---|---|
| A. Per-read approval (a card for each `asb admin ...`) | strongest control over each use | a maintenance task reads several views; a card per read trains the human to press Approve, which weakens every other card |
| B. A timed grant the agent requests | self-service | grants are approval policy; it would put "admin read" in the grant machinery and invite scope creep |
| C. An agent-requested card (a new `Request` mode) that sets the role | self-service with one approval | a `Request` can be reached by YOLO (whose exclusion list is a denylist), notification buttons, the approver app and HA; it has no deny cooldown when `names` is empty; and it puts agent prose on a card. Enrollment is safe precisely because it is *not* a `Request` |
| **D. A per-client capability the human turns on, with an expiry** | the human picks which machine is the maintenance agent and for how long; no cards; easy to see and to end | one more control on the Clients page |

**Recommendation: D, and only D.** C is rejected for the reasons in the table. If Ryan later wants self-service, it
should be built like enrollment, as a pending object in `ClientStore` with its own limiter and cooldown, decided only
on the approval site. It should not be a `Request`.

**The control.** The Clients tab gets an "Admin read" control for each active client: *Off* (the default), *8 hours*
or *7 days*. There is no "until turned off": the role always ends, and renewing it is a deliberate human act.
- It is an approval-site POST, `/clients/admin_read`, handled by `_clients_post` like rename and disable. It accepts
  exactly `hours` = `0` (off), `8` or `168`; anything else is refused with a fixed message.
- It is **added to the explicit CSRF path tuple** in `approval_handler`. The dispatcher matches the `/clients/`
  prefix, but the CSRF gate lists exact paths, so a new path missing from the tuple would skip CSRF. A test pins this.
- It is audited as `client_admin_read_set` `{client_id, client_name, hours, by}`, HIDDEN from agents.
- No `/v1/approver/*` route, client route or proposal type can set it.

**State: memory only.** The role lives in `ClientStore` memory (`{client_id: until}`) and is **not** written to
`clients.json`, like http sessions. This means:
- A broker restart ends every role, and the human turns it on again if still wanted.
- A failed disk write can never keep or revive a role, a stale file can never bring one back, and there is no
  persisted field to validate or tamper with.
- Turning it off, disabling, revoking or removing the client deletes the entry at once.
- Expiry is checked against the clock on every read. `_clients_sweeper` deletes expired entries and logs
  `client_admin_read_expired` once; deleting the entry is what stops a repeat.
- Turning it on is refused for a disabled or revoked client.

### Read-only, enforced at the route

The gates run in this order for any path `p` where `p == "/v1/admin" or p.startswith("/v1/admin/")`. `p` is taken
from `urllib.parse.urlsplit(self.path).path`, never from the raw `self.path`:

1. **Existing listener checks, unchanged.** The peer refusal in `parse_request()` and the egress-marker refusal run
   first, as for every client route.
2. **Method, before authentication and before the body.** Any method but GET on an admin path answers 405 and sets
   `close_connection = True` without reading the body, so unread body bytes on a keep-alive socket can never be
   parsed as a next request. This happens before `_authed()` as well, so an unauthenticated POST, PUT, PATCH or
   DELETE with a body is handled the same way. `do_POST` checks the admin prefix first; `_no_write` (PUT, PATCH,
   DELETE, which already answer 405 today) checks it before calling `approver_mod.handle` and `_authed()`. HEAD and
   OPTIONS have no handler, so `BaseHTTPRequestHandler` answers 501 and never reaches `admin_api`. An authenticated
   caller's refused method is audited as `admin_read_refused` `{reason: method}`; an unauthenticated one is covered
   by `client_auth_failed`.
3. **Authentication.** `_authed()` as for every client route (401 or 403).
4. **Limiter, before the role check.** 30 admin calls per client per 10 minutes, charged for **every** authenticated
   call on an admin path, whether the role is on or not. A client without the role therefore cannot hammer the 403,
   and the index counts too. Over the limit is 429, audited once per window.
5. **Role.** `broker.clients.admin_read_ok(client_id)` is true only for an `active` client that has a live entry and
   is not in `_revoked`. Otherwise 403 `{"error": "admin read is not enabled for this client", "code":
   "admin_read_off"}`, the same whatever the reason. `admin_read_ok()` only reads; it never deletes an expired
   entry, because the sweeper's deletion is what logs `client_admin_read_expired` exactly once. (`GET /v1/admin`
   answers here with `enabled: false` instead of 403.)
6. **View and query.** Unknown view is 404 (`view`); bad query is 400 (`query`); an unknown credential name is 404
   (`not_found`).
7. **Snapshot.** `admin_api` does not receive the `Broker`. It receives an `AdminSnapshot` built by
   `Broker.admin_snapshot(view)`: plain dicts and lists, already projected through `VIEWS`. The builder:
   - copies in-memory state under the existing locks, filtering `_by_id` and `_clients` itself instead of calling
     `pending()` (which expires entries as it reads);
   - never calls `available()` (which can start a vault refresh), `refresh_catalog()`, `machines.rdns()` or any
     backend read;
   - never reads a file while holding `_lock` or `_cfg_lock`, because the watchdog treats a stuck lock as a dead
     broker.

   Views 4 to 6, and `backend.failing_days`, read only the rollup.

Across all of these:

- **`Cache-Control: no-store` on every response for an admin path**, including the 401 from `_authed()`, the peer
  refusal, the 405s, the 429 and the 403. The simplest way to do this is for `_json()` on the client listener to set
  it on every response (every client API answer is per-caller and dynamic). The 501 for HEAD and OPTIONS comes from
  the standard library with no body.
- **No side effects on the request path.** Only `admin_api` reads the capability. A test proves that a request from
  a client with the role gets exactly the same risk assessment, decision path, notification and audit as the same
  request without it.
- Responses are capped at 256 KB.

## Exposure

### HTTP

| Route | View |
|---|---|
| `GET /v1/admin` | `{enabled: bool, views: [...]}`, nothing else (no expiry: see below). It answers with the role off, so an agent can tell why it is refused. It goes through the same gates and limiter as every admin route and is audited as `admin_read` with `view: index` |
| `GET /v1/admin/clients` | 1 |
| `GET /v1/admin/broker` | 2 |
| `GET /v1/admin/credentials[?name=N]` | 3 |
| `GET /v1/admin/delivery[?days=N]` | 4 |
| `GET /v1/admin/audit-rates[?days=N]` | 5 |
| `GET /v1/admin/queue` | 6 |

Responses are JSON only. Unknown views and trailing slashes are 404. Unknown or repeated query parameters, `days`
outside 1 to 30, and non-ASCII values are 400 with a fixed message.

`GET /v1/admin` says only whether the caller holds the role. It does not give the expiry, even bucketed: polled, a
bucket crossing gives the moment the human turned the role on. A client can still see its own role switch on or off
by polling, to within the limiter's 20 seconds. That tells it the human was on the Clients page then, and the human
usually says so anyway. Every such poll is an audited `admin_read`, so the polling itself is visible on the Clients
tab.

### CLI: the Rust `asb` (`crates/asb-cli`)

The task asked for parity between `client/asb` and `crates/asb-cli`. AGENTS.md (decided 2026-11-27) says the Rust
`asb` is the only maintained client and `client/asb` is frozen, with no new features. This design follows AGENTS.md
and adds the command to Rust only. If Ryan wants `asb admin` in the Python client as well, that reverses the
2026-11-27 decision and should be decided explicitly (open question 4).

```
asb admin                              # role state and the list of views
asb admin clients [--outdated] [--json]
asb admin broker [--json]
asb admin credentials [NAME] [--json]
asb admin delivery [--days N] [--json]
asb admin audit-rates [--days N] [--json]
asb admin queue [--json]
```

- The command lives in `crates/asb-cli/src/cmd_admin.rs`.
- Text output is one table per view; `--json` passes the broker's JSON through.
- Exit codes are the ones `asb audit` uses (`cmd_audit.rs`): 401, 403 and 429 are all `BROKER` (3). `DENIED` (4)
  stays reserved for a human denying a request or an enrollment, and `SLOW_DOWN` (9) for plans.
- **Rust-only without breaking the Python gates**, following the precedent of `asb update --pin-from` (#175) and
  `asb http -o` (#88):
  - `client/asb` gets only the help and guide text for `admin`, marked "Rust asb only", and no implementation. This
    keeps `tools/sync_cli_text.py` and `tests/test_cli_text_sync.py` passing, with the generated
    `crates/asb-cli/text/*` committed.
  - The version bump changes `CLI_VERSION` in `client/asb` as well, because `tests/test_client_versions.py` pins it
    with the Rust `USER_AGENT` and `LATEST_CLIENT_VERSION`.
  - CLI tests for `asb admin` run the Rust binary directly under `@unittest.skipUnless(shutil.which("cargo"))`, as
    `tests/test_update_tls_pin.py` does. They never call `python client/asb admin`, so they pass in the normal suite
    and under `tools/run_tests_against_rust_cli.py` alike.
- The help and guide text, `docs/cli.md` and `docs/reference.md` each get a section.
- A CLI version bump moves `LATEST_CLIENT_VERSION` through its usual three-way pin.

### Audit

- `admin_read` `{view, client_id, client_name, peer, rows, truncated, name?}` for every successful read, including
  the index. The caller's own `/v1/audit` shows it with `view` and `rows` only.
- `admin_read_refused` `{client_id, client_name, peer, reason: off | rate | method | view | query | not_found}`, at
  most once per client per reason per window. The caller sees it with `reason` only.
- `client_admin_read_set`, `client_admin_read_expired` and `notify_transport_failed` are HIDDEN.
- **Where the human sees the reads.** The History page cannot show them as things stand: `History._fold()` keeps
  only events with a request id and starts rows only on `requested`. So the Clients tab gets an "Admin reads" panel
  on each client that has held the role: the last 50 `admin_read` and `admin_read_refused` events (time, view,
  rows, reason), read from a small in-memory ring that the broker fills as it logs them. The full record stays in
  `audit.jsonl`.
- `tests/test_audit_api.py:event_names_in_broker()` scans a fixed list of modules that includes neither `clients.py`
  nor a new `admin_api.py`, so today's "every event is classified" test would not see these events. The build adds
  both modules to that list. `notify_transport_failed` is logged from `broker.py`, so `notify.py` stays off the list:
  adding it would match its internal `log("internal")` label.

## Network map risk

View 1 together with `allowed_hosts` in view 3 is a partial map of the network: every machine's last address and
`user@host` claim, and every host the broker holds a credential for. A compromised admin-read client gets that. The
design limits it in these ways:

- **Who**: off by default, set per client, and turned on only by the human on the approval site, for one maintenance
  machine.
- **How long**: 8 hours or 7 days, checked on every read, ended by disable, revoke, remove or a broker restart.
- **How much**: no per-client credential use, no request contents, no CIDRs, no SSH host keys, no vault or HA
  addresses and no enrollment history, with `last_seen` rounded to the hour. Credential hosts are already visible to
  every client through `/v1/secrets`.
- **How often**: a dedicated limiter, so the agent cannot poll `last_source` to follow machines as they move.
- **Visible**: the Clients tab shows "admin read until ..." on the client that holds the role, with the time of its
  last admin read, and its "Admin reads" panel lists the recent reads and refusals.
- **Exact or masked `last_source`**: exact by default, because the upgrade task is "find the machine" and a /24 does
  not find it. Setting `clients.admin_read_mask_sources: true` shows a /24 (IPv4) or /64 (IPv6) instead.
  `clients.parse_config` rejects unknown keys under `clients` today, so the build adds this key there (open
  question 2).

The residual risk, stated plainly: an attacker who owns the one admin-read agent learns which machines run asb,
where they last connected from, and which hosts the broker has credentials for. That attacker gains no way to get a
request approved. Nothing here touches approval, and no policy, risk or presence signal is visible in any view, alone
or combined.

## Test plan

Python tests in `tests/`, using the fake clock wherever time matters:

1. **Routes** (`test_admin_api_routes.py`). For `GET /v1/admin` and each `/v1/admin/*`:
   - no key, a bad key, a revoked or disabled client, the role off, the role expired (exactly at expiry and one second
     after), or the role held by a different client each give the exact 401 or 403; with the role on, 200;
   - POST with a body and a second request pipelined on the same connection gives 405, and the pipelined request is
     never answered. The test checks `close_connection` directly as well, because `client_handler` speaks HTTP/1.0 by
     default and would close the socket anyway; a spy on `rfile` shows the body was not read;
   - the same for PUT, PATCH and DELETE, and for all four without a key (405, not 401: the method gate comes first);
   - HEAD and OPTIONS give 501 and never reach `admin_api`;
   - a client without the role is charged by the limiter: its 31st call gives 429, not 403;
   - `/v1/admin/`, `/v1/admin/clients/`, an unknown view, unknown or repeated query parameters, `days` of `0`, `-1`,
     `31` or `abc`, and non-ASCII values give 404 or 400 with fixed text;
   - the egress-marker refusal and proxy-only peer rules still apply;
   - every admin response, success or error (401, the peer refusal, 403, 404, 400, 405, 429), has
     `Cache-Control: no-store`.
2. **Allowlist** (`test_admin_views_allowlist.py`):
   - every view's keys equal its `VIEWS` entry exactly;
   - a new field on a client record or in credential metadata does not appear until it is listed;
   - `features` contains exactly the listed flags.
3. **No leak** (`test_admin_no_leak.py`):
   - Fixtures plant distinctive markers in every secret value, client hash, session and plan id, enrollment code, CSRF
     and OIDC token, `allowed_user`, approver names, and `created.by` (a user name and `policy:auto-create`).
   - More markers go in trusted CIDRs, vault and HA URLs, the Telegram chat id, guidance text and an invalid guidance,
     an alias, auto and SSH rules, a grant, an Always approval, YOLO state, risk reasons, `auto_approve_max` and trust
     warnings.
   - And in web push endpoints and VAPID keys, APNs key id, team and device names and ids, OAuth2 endpoints and
     variable roles, the WebSocket handshake and origin, `ssh_hosts`, destination-guard CIDRs and own ports, the
     server directory's host keys, other clients' ids, `approved_by` / `disabled_by` / `revoked_by` /
     `enrolled_from`, and another client's admin-read state.
   - And in `rejected` records: another client's host name, a denial-cooldown message naming a credential, an
     internal secret's name, an OAuth2 variable role, and `plan: client_policy`. None of them may reach view 5,
     whose validation table must drop them.
   - Positive control first: the test asserts that every marker is present in the fixtures and that every view is
     non-empty.
   - Then it fetches every view with every parameter and checks that no marker appears in any response or in the
     `admin_read` record.
4. **No policy signal** (`test_admin_no_policy_signal.py`):
   - Pairs of brokers differ only by one of: `approval: allow`, `auto_approve_max`, a timed grant, an Always approval,
     an auto rule, an SSH rule, a plan (and `plans: false`, `plans.deny_secrets`), a per-client override, YOLO on, or
     an invalid guidance.
   - Both run the same traffic: requests that are `deciding` when read, routing requests, requests the human denies
     and lets expire on the prompting broker, other clients' plans, sessions and ws-sessions, and, on both, a failing
     notification transport (the only one configured, and separately a second one beside a working one).
   - **All six views** must be byte-identical, with no waiver for counts. This is the test that catches a number that
     depends on whether a human was asked.
5. **Delay** (`test_admin_delay.py`):
   - A delivery failure, a backend failure, a failed request, an expired request and a request waiting over an hour
     today are not visible in views 2 (`failing_days`), 4, 5 or 6; they appear once the UTC day closes.
   - A request that waited 59 minutes does not mark its day in `stuck_days`; one that waited 61 minutes does.
   - Nothing in views 4 to 6 changes between two reads on the same day, whatever happens in between.
6. **Request path unchanged** (`test_admin_request_path_unchanged.py`): the same request from a client with and
   without the role gives the same assessment, decision path, notifications and audit.
7. **Capability** (`test_admin_capability.py`):
   - the Clients-page control, with identity and CSRF, refuses a missing CSRF token, and `/clients/admin_read` is in
     the CSRF tuple;
   - the approval site's peer and Origin checks apply;
   - `hours` of `0`, `8` and `168` work; `1`, `9999`, `-8`, `abc` and a missing value are refused; the role is
     refused for disabled or revoked clients;
   - disable, revoke and remove end the role, and so does a restart (the role is not in `clients.json` afterwards);
   - the sweeper logs expiry exactly once, and a read after expiry (before the sweep) gives 403 without deleting the
     entry;
   - no `/v1/approver/*` route can set the role;
   - the Clients tab shows the role and its "Admin reads" panel; the panel holds at most 50 entries.
8. **Audit** (`test_admin_audit_events.py`):
   - each read, including the index, writes one `admin_read`;
   - each refusal reason (`off`, `rate`, `method`, `view`, `query`, `not_found`) is logged and coalesced per window,
     and the caller's `/v1/audit` shows it with `reason` only;
   - the caller's `/v1/audit` shows its own reads with only `view` and `rows`, and never shows
     `client_admin_read_set`, `client_admin_read_expired` or `notify_transport_failed`;
   - `notify_transport_failed` fires on a single-transport broker and on a multi-transport one with one transport
     failing, once per failed transport;
   - the new events are classified, with `clients.py` and `admin_api.py` added to `event_names_in_broker()`.
9. **Edge cases in views 3 and 5**:
   - `?name=` with an internal secret or an alias gives the same 404 as an unknown name, while a real name gives 200;
   - other clients' plan, session, ws-session, `admin_read` and `admin_read_refused` events never appear;
   - `client_auth_failed` and `client_disabled_denied` carry no client;
   - a `failed` and an `http_failed` on one request count as one failure;
   - a log larger than one scan pass, and a response over 256 KB, still give valid JSON with `truncated: true`;
   - an active and a revoked client with the same name are both listed;
   - `last_seen` is rounded down to the hour and `created` to the day; with `clients.admin_read_mask_sources: true`,
     IPv4 shows a /24, IPv6 a /64, and an IPv4-mapped IPv6 address a /24 of its IPv4 part; `parse_config` accepts the
     key and rejects a non-boolean;
   - `tls_pins` is `[]` both for a chain-verified credential and for one with `tls_verify: false`, and the two rows
     are otherwise identical.
10. **Rollup** (`test_admin_rollup.py`): rotation and truncation of the audit log trigger a rebuild; a corrupt or
    unwritable rollup is rebuilt, and views 4 and 5 say `available: false` meanwhile; the file is mode `0600` and
    written atomically; `audit=None` gives `available: false`; the rollup never reads the log while `_lock` or
    `_cfg_lock` is held (checked by holding each lock during a refresh).
11. **Limiter** (`test_admin_rate_limit.py`): the 31st call in a window, index calls included, gives 429 and is
    audited once.
12. **Facade and snapshot purity** (`test_admin_facade.py`):
    - `admin_api` imports no module that changes state and never receives the `Broker`;
    - for each view, `Broker.admin_snapshot()` makes no backend, vault or `rdns` calls and starts no catalog refresh;
    - with expired requests in `_by_id` and expired enrollments in `ClientStore._pending`, `_by_id`, `_pending`,
      `_cooldown` and the audit log are unchanged after every view (no `expired` event is written by a read). This
      is checked with spies, not only by inspecting imports.
13. **`/v1/status`** (with bead `agent-secret-broker-89s`): `tests/test_e2e.py` asserts that `auto_approve_max` and
    `timed_grants` are absent.

Rust CLI:

14. Unit tests in `cmd_admin.rs`, and `tests/test_cli_admin.py`, which runs the Rust binary directly (skipped without
    cargo, as `test_update_tls_pin.py` is). They cover each subcommand's text and `--json` output, `--outdated`,
    empty views, `available: false`, `truncated: true`, and exit code 3 for 401, 403 and 429. `test_cli_text_sync.py`
    passes with the "Rust asb only" help text in `client/asb`. `cargo fmt`, `clippy` and `test` run as in AGENTS.md.

Manual check, by Ryan on a test broker (not production): turn the role on for one client, run each view, compare
`asb admin clients` with the Clients tab, and check that the "Admin reads" panel shows each read.

## Rollout

1. Bead `agent-secret-broker-89s`: drop `auto_approve_max` and `timed_grants` from `/v1/status`. This is small and
   separate.
2. Server: `admin_api.py`, the snapshot builder, the rollup, the notifier adapter and `notify_transport_failed`, the
   capability in `ClientStore`, the Clients-page control and "Admin reads" panel, `Cache-Control` in the client
   listener's `_json()`, the audit events and the tests. The routes answer 403 for every client
   until the human turns the role on, so this can ship dark.
3. The Rust CLI, the docs and the version bump.

## Open questions for Ryan

1. Is the Clients-page capability (option D), for 8 hours or 7 days and held in memory only, the model you want?
2. Should `last_source` be exact by default with an option to mask it, or masked by default?
3. Views 4 to 6 give yes/no per completed day instead of the pending and expired *counts* the task asked for, because
   every such count depends on whether a human was asked. Is that acceptable, with counts left to a human-side page?
4. Rust CLI only, as AGENTS.md says, or should the frozen Python client get `asb admin` too?

## Review changes (revision 2)

From the agy review of revision 1:

- **Corrected facts:**
  - PUT, PATCH and DELETE already answer 405 through `_no_write`.
  - Only `ClientStore` has `unreadable` and `unsaved()`.
  - The catalog stores no `kind`.
  - `created` is `{"by", "at"}`, and `guidance_invalid` is an error string.
  - `approval` values are `prompt` / `allow`.
  - `_catalog_stats` has different keys than revision 1 said, and not all features are booleans.
  - Listener state is not tracked.
  - Client names are not unique.
  - `clients.parse_config` rejects unknown keys.
  - The Python client is frozen.
- **Removed leaks:**
  - human identity and policy: `created` and `created_by_agent` (which carry `policy:auto-create`), `guidance_invalid`
    and `timed_grants`;
  - recoverable hidden events: `sent` counts (which give back `notified`), per-client plan and session events, and
    other clients' `admin_read_refused`;
  - live state: subscription state, live and per-mode pending counts, `deciding` requests, hourly buckets, exact
    `last_seen` and exact role expiry;
  - approval-site weaknesses: trust and config warnings, and the proxy-secret flag and trusted-peer counts.
- **Access model:**
  - dropped the agent-requested card and the "until turned off" duration;
  - made the role memory-only, so a stale or failed write can never revive it;
  - added the CSRF tuple entry and defined how expiry is logged.
- **Route:**
  - the path is matched exactly or by prefix on the parsed path;
  - `close_connection` is set when a body is refused, and `Cache-Control: no-store` on every response;
  - the limiter counts the index;
  - added snapshot purity rules, and a rollup instead of scanning the log at request time.
- **Tests:**
  - the event-scan module list;
  - all six views in the policy-signal test, with no waiver for counts;
  - positive controls;
  - transport and query edge cases;
  - the capability lifecycle, and spies on the snapshot builder.

## Review changes (revision 3)

From the agy review of revision 2:

- **New rule: no number that depends on whether a human was asked.** Delivery failure counts, expiry counts,
  pending counts and upstream execution counts could each be subtracted from request counts to recover how many
  requests skipped the prompt. Views 4 to 6 now give yes/no per completed day or sets of classes. View 5 no longer
  has the `upstream` totals or per-credential counts, and view 6 has nothing live: no `stuck` count, no enrollments,
  and no live proposals.
- **Fixed-class mapping with deny by default** for `rejected` reasons, which carry host names, credential names,
  OAuth2 variable roles, denial cooldowns and plan policy. Failures are counted once per request id.
- **TLS:** only `tls_pins` is shown. The "attention" flag was the same fact as "verification off" under another name,
  so it is gone.
- **Facts:** `backend_error` is logged only by `warm_backend()`, so release-time vault failures come from `failed`
  records; `notify.build()` skips `_deliver` with one transport, so every transport is wrapped, and the event is
  logged from `broker.py`; `notify` includes a legacy `ha_url` ticker; `pending()` expires entries as it reads, so
  the snapshot never calls it; exit codes follow `asb audit` (3 for 401, 403 and 429); History cannot show
  request-less events, so the reads go in an "Admin reads" panel on the Clients tab.
- **Rust-only plan made concrete**, following #175: help text in `client/asb` marked "Rust asb only", the version pin
  kept in both, and CLI tests that run the Rust binary directly.
- **Route:** the gate order is fixed (method before auth and body, the limiter before the role check);
  `Cache-Control: no-store` is set by `_json()` for every client-listener response; `admin_read_ok()` never deletes;
  `hours` accepts only 0, 8 and 168; `GET /v1/admin` gives no expiry and is audited.
- **Rollup:** `0600`, atomic writes, rotation detection, a rebuild on corruption, `available: false` when there is no
  log, and a synchronous refresh hook for tests.
- **Tests:** a failing transport, denials, expiries, overrides and other clients' plans and sessions in the
  policy-signal test; many more no-leak markers; unauthenticated writes; HTTP/1.0-proof keep-alive checks;
  `pending()` side effects; rollup resilience; duration validation.
