# Proposal: read-only admin access for agents (`asb admin`, `/v1/admin/*`)

Status: **proposal, not built.** Waiting for Ryan's review. Nothing here is implemented.

Ryan's decision on item 362: "We need a read-only administrative access to asb for agents, so that you can find
information you need to maintain and improve the product, without creating new security risks or being able to work
around human approval."

Revision 2 follows a read-only review by antigravity (agy). Its findings are folded in and listed under "Review
changes" at the end.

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
  config summary, credential metadata, delivery health, audit failure rates across clients, and request-queue counts.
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
- **Cleaned values.** Strings are printable ASCII and capped; times are ISO-8601 UTC; counts are integers.
- **Delay and buckets.** Any count derived from the audit log or the notifier covers **completed UTC days** only,
  never today. A day is the smallest bucket. A maintainer needs "web push failed 14 times on 2027-01-03", not "in the
  last hour".
- **No cross-view subtraction.** No view reports both "requests decided" and "notifications sent", or any other pair
  whose difference is the number of requests that did not prompt. See view 5.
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
| `backend.errors_by_day` | counts of `backend_error` and `catalog_error` events per completed day, by error class (`audit_api.error_class`). This also covers backend failures at release time, which do not clear `_backend_ok` |
| `catalog`: `count`, `invalid`, `adopted`, `loaded_at` | `_catalog_stats` (its actual keys) |
| `notify` | the notifier types configured: `ticker`, `telegram`, `webpush`, `apns`, from `cfg.notify` |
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
| `tls.mode` | `ca` (the default chain) or `pinned`; see below for `tls_verify: false` |
| `tls.pins` | the sha256 fingerprints from `tls_fingerprint` (`tlspin.pin_list`) |
| `ssh.fingerprint` | `sshkey.fingerprint(sshkey.blob_from_line(ssh_public_key))` (the public key is already in `/v1/secrets`) |
| `attention` | true when the credential needs a human look (see `tls_verify: false` below) |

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

**`tls_verify: false`.** Reporting `tls.mode: off` tells an attacker with a network position which upstreams it can
intercept. It is also a real maintenance finding. The recommendation is to report such a credential with `tls.mode`
and `tls.pins` left out and `attention: true`. The agent can then tell the human "this credential needs a TLS look"
without the view saying that verification is off. This is open question 3.

### 4. Delivery: `GET /v1/admin/delivery[?days=N]` (`asb admin delivery [--days N]`)

Today's audit hides delivery events (`notify_failed`, `webpush_send_failed`, `apns_send_failed`,
`telegram_poll_error`, `approver_app_silent` and others) because they tell when the approver can be reached. This view
keeps them useful for maintenance and useless for timing:

| Shown | Rule |
|---|---|
| per notifier type, per completed day (up to 30): `failed` and `failure_classes` (`{class: count}`) | failures only; **no `sent` count** |

Left out:
- Sends and receipts. A `sent` count per day, set against view 5's request counts, would recover how many requests did
  not prompt: the hidden `notified` event, by subtraction.
- Subscription and device state. It changes during a send, so it shows live reachability.
- Per-request events: `notified`, `notify_held`, `notify_released`, `notify_display_ack`, `push_confirmed` and
  `push_unconfirmed`.
- Approver-app check-ins, and device names and ids.
- Today.

**Instrumentation needed.** The audit log does not record every transport failure today. `notify._deliver` reports
only when *all* transports fail, so one failed `ticker` or `telegram` send beside a successful one is not logged. The
build adds one HIDDEN event, `notify_transport_failed` `{type, error_class}`, logged once per failed transport. It
carries no request id.

### 5. Audit failure rates: `GET /v1/admin/audit-rates[?days=N]` (`asb admin audit-rates [--days N]`)

Daily aggregates over the whole audit log, all clients, completed days only, up to 30 days.

| Shown | Rule |
|---|---|
| `by_client`: rows of `{day, client, requests, failed, failure_classes}` | `requests` counts `requested` events; `failed` counts `failed`, `http_failed`, `rejected` and `bad_request`; classes come from `audit_api.error_class()` and the fixed `rejected` reasons; `client` is the name |
| `upstream`: rows of `{day, status_class, count}` | `http_executed` status codes by class (2xx, 3xx, 4xx, 5xx, refused), all clients together |
| `auth`: rows of `{day, client_auth_failed, client_disabled_denied}` | totals only: no peer, no client, no client id |
| `credentials`: rows of `{day, credential, requests, failed}` | totals per credential, **with no client column**: a client-by-credential matrix is a map of who uses what |

Left out:
- `approved`, `denied` and `expired` per client or per credential. Their split, and their timing set against delivery,
  is approval context. The expired total is in view 6, as a daily number.
- Every `HIDDEN` event, as an event or as a count.
- Plan, session and ws-session events: they are per-client activity that each agent sees for itself only.
- Other clients' `admin_read` and `admin_read_refused` events: a `rate` refusal only happens to a client that holds
  the role.
- URLs, argv, hosts, approver, channel, peers and ids.

**Cost.** The broker keeps a daily rollup file beside the audit log. A background thread builds it, reads only the
lines added since its last run (each pass is bounded by `audit_api.MAX_SCAN_LINES` and `INDEX_WINDOW_BYTES`), and
never holds `_lock` or `_cfg_lock`. A request reads only the rollup; it never scans the log. A response over 256 KB
drops the oldest days first and sets `truncated: true`, and the JSON stays valid.

### 6. Queue: `GET /v1/admin/queue` (`asb admin queue`)

| Shown | Rule |
|---|---|
| `stuck` | the number of requests in `Broker.pending()` (status `pending`, not a session call, not routing) that are **older than one hour**, bucketed `0`, `1-5`, `6-20`, `>20` |
| `expired_by_day` | `expired` totals per completed day, all clients and modes together, last 7 days |
| `enrollments_waiting` | bucketed `0` / `1+` |
| `proposals_waiting` | machine proposals (`machines.staged()`) and guidance and rules proposals as one bucketed count, not counted twice |

Left out: live pending counts, counts by mode, the oldest request's age, `deciding` and `running` requests (these
include auto-approved and policy releases still in flight), and request ids, names, clients, purposes, URLs and
approvers.

Why: a live pending count polled every 20 seconds shows when the human is answering. A per-mode count shows YOLO
draining some modes while `store`, `credential`, `rules`, `guidance` and `plan` stay pending. "Stuck for over an
hour" is the maintenance signal (nobody is working the queue), and it moves too slowly to time a request.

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
   displayed or held, and live delivery or queue state. Every count is for completed days, or (in view 6) for requests
   older than an hour.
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
- It is an approval-site POST, `/clients/admin_read`, handled by `_clients_post` like rename and disable.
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

1. **One dispatcher.** In `client_handler` the path is taken from `urllib.parse.urlsplit(self.path).path` and matched
   as `p == "/v1/admin" or p.startswith("/v1/admin/")`. The check runs after `_authed()`, before every other client
   route, and after the existing egress-marker and peer checks, which apply unchanged.
2. **Methods.** Only GET reaches `admin_api`:
   - `do_POST` answers an admin path with 405 before reading the body and sets `close_connection = True`, so unread
     body bytes on a keep-alive socket cannot be parsed as the next request.
   - PUT, PATCH and DELETE already go to `_no_write`, which answers 405 after `_authed()`. That stays, and
     `close_connection = True` is added for admin paths.
   - HEAD and OPTIONS have no handler, so `BaseHTTPRequestHandler` answers 501, which is fine.
   - Each refused method is audited as `admin_read_refused` `{reason: method}`, at most once per client per window.
3. **Capability check in the broker.** `admin_api.handle` calls `broker.clients.admin_read_ok(client_id)`. It is true
   only for an `active` client that has a live entry and is not in `_revoked`. Otherwise the answer is 403
   `{"error": "admin read is not enabled for this client", "code": "admin_read_off"}`, the same whatever the reason.
4. **A read-only facade.** `admin_api` does not receive the `Broker`. It receives an `AdminSnapshot` built by
   `Broker.admin_snapshot(view)`: plain dicts and lists, already projected through `VIEWS`. The builder:
   - copies in-memory state under the existing locks;
   - never calls `available()` (which can start a vault refresh), `refresh_catalog()`, `machines.rdns()` or any
     backend read;
   - never reads a file while holding `_lock` or `_cfg_lock` (the watchdog treats a stuck lock as a dead broker).

   Views 4 and 5 read only the rollup file.
5. **No side effects on the request path.** Only `admin_api` consults the capability. A test proves that a request
   from a client with the role gets exactly the same risk assessment, decision path, notification and audit as the
   same request without it.
6. **Its own limiter.** 30 admin calls per client per 10 minutes, counting every `/v1/admin*` call including the
   index. Over the limit is 429, audited once per window. Responses are capped at 256 KB.
7. **Headers.** Every admin response, 200 or error, sets `Cache-Control: no-store`. `_json()` does not set it today,
   so `admin_api` passes it explicitly.

## Exposure

### HTTP

| Route | View |
|---|---|
| `GET /v1/admin` | `{enabled: bool, remaining: "<1h" \| "<8h" \| "<7d", views: [...]}`. It answers with the role off, so an agent can tell why it is refused. The limiter counts it, but it is not an `admin_read` event. `remaining` is bucketed so it does not give away the moment the human turned the role on |
| `GET /v1/admin/clients` | 1 |
| `GET /v1/admin/broker` | 2 |
| `GET /v1/admin/credentials[?name=N]` | 3 |
| `GET /v1/admin/delivery[?days=N]` | 4 |
| `GET /v1/admin/audit-rates[?days=N]` | 5 |
| `GET /v1/admin/queue` | 6 |

Responses are JSON only. Unknown views and trailing slashes are 404. Unknown or repeated query parameters, `days`
outside 1 to 30, and non-ASCII values are 400 with a fixed message.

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
- Exit codes follow the existing scheme: 401 and 403 `admin_read_off` give the "denied" code, and 429 the rate-limit
  code.
- The help and guide text, `docs/cli.md` and `docs/reference.md` each get a section.
- A CLI version bump moves `LATEST_CLIENT_VERSION` through its usual three-way pin.

### Audit

- `admin_read` `{view, client_id, client_name, peer, rows, truncated, name?}` for every successful read. The caller's
  own `/v1/audit` shows it with `view` and `rows` only; the human History page shows all of it.
- `admin_read_refused` `{client_id, client_name, peer, reason: off | rate | method | view | query}`, at most once per
  client per reason per window. The caller sees it with `reason` only.
- `client_admin_read_set`, `client_admin_read_expired` and `notify_transport_failed` are HIDDEN.
- `tests/test_audit_api.py:event_names_in_broker()` scans a fixed list of modules that includes neither `clients.py`
  nor a new `admin_api.py`, so today's "every event is classified" test would not see these events. The build adds both
  modules to that list, and `notify.py` too if the new event is logged there.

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
  last admin read, and History lists every `admin_read`.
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
   - POST with a body and a second request pipelined on the same keep-alive connection gives 405, the body is not
     read, and the connection closes;
   - PUT, PATCH and DELETE give 405; HEAD and OPTIONS give 501 and never reach `admin_api`;
   - `/v1/admin/`, `/v1/admin/clients/`, an unknown view, unknown or repeated query parameters, `days` of `0`, `-1`,
     `31` or `abc`, and non-ASCII values give 404 or 400 with fixed text;
   - the egress-marker refusal and proxy-only peer rules still apply;
   - every admin response, success or error, has `Cache-Control: no-store`.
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
   - Positive control first: the test asserts that every marker is present in the fixtures and that every view is
     non-empty.
   - Then it fetches every view with every parameter and checks that no marker appears in any response or in the
     `admin_read` record.
4. **No policy signal** (`test_admin_no_policy_signal.py`):
   - Pairs of brokers differ only by one of: `approval: allow`, `auto_approve_max`, a timed grant, an Always approval,
     an auto rule, an SSH rule, a plan, YOLO on, or an invalid guidance.
   - Both run the same traffic, including requests that are `deciding` when read and routing requests.
   - **All six views** must be byte-identical, with no waiver for counts.
5. **Delay** (`test_admin_delay.py`):
   - A delivery failure, a failed request and an expired request today are not visible in views 4, 5 or 6; they appear
     once the UTC day closes.
   - A request pending 59 minutes is not in `stuck`; at 61 minutes it is.
6. **Request path unchanged** (`test_admin_request_path_unchanged.py`): the same request from a client with and
   without the role gives the same assessment, decision path, notifications and audit.
7. **Capability** (`test_admin_capability.py`):
   - the Clients-page control, with identity and CSRF, refuses a missing CSRF token, and `/clients/admin_read` is in
     the CSRF tuple;
   - the approval site's peer and Origin checks apply;
   - the two durations work, and the role is refused for disabled or revoked clients;
   - disable, revoke and remove end the role, and so does a restart (the role is not in `clients.json` afterwards);
   - the sweeper logs expiry exactly once;
   - no `/v1/approver/*` route can set the role.
8. **Audit** (`test_admin_audit_events.py`):
   - each read writes one `admin_read`;
   - the caller's `/v1/audit` shows its own reads with only `view` and `rows`;
   - the new events are classified, with `clients.py` and `admin_api.py` added to `event_names_in_broker()`.
9. **Edge cases in views 3 and 5**:
   - `?name=` with an internal secret or an alias gives the same 404 as an unknown name, while a real name gives 200;
   - other clients' plan, session, ws-session, `admin_read` and `admin_read_refused` events never appear;
   - `client_auth_failed` and `client_disabled_denied` carry no client;
   - a log larger than one scan pass, and a response over 256 KB, still give valid JSON with `truncated: true`;
   - an active and a revoked client with the same name are both listed.
10. **Limiter** (`test_admin_rate_limit.py`): the 31st call in a window, index calls included, gives 429 and is
    audited once.
11. **Facade and snapshot purity** (`test_admin_facade.py`):
    - `admin_api` imports no module that changes state and never receives the `Broker`;
    - for each view, `Broker.admin_snapshot()` makes no backend, vault or `rdns` calls and starts no catalog refresh;
    - `_clients` and `_by_id` are unchanged afterwards. This is checked with spies, not only by inspecting imports.
12. **`/v1/status`** (with bead `agent-secret-broker-89s`): `tests/test_e2e.py` asserts that `auto_approve_max` and
    `timed_grants` are absent.

Rust CLI:

13. Unit tests in `cmd_admin.rs`, plus the Python suite run against the Rust binary. They cover each subcommand's text
    and `--json` output, `--outdated`, empty views, `truncated: true`, and the exit codes for 401, 403 and 429. `cargo
    fmt`, `clippy` and `test` run as in AGENTS.md.

Manual check, by Ryan on a test broker (not production): turn the role on for one client, run each view, compare
`asb admin clients` with the Clients tab, and check that History shows each read.

## Rollout

1. Bead `agent-secret-broker-89s`: drop `auto_approve_max` and `timed_grants` from `/v1/status`. This is small and
   separate.
2. Server: `admin_api.py`, the snapshot builder, the rollup, `notify_transport_failed`, the capability in
   `ClientStore`, the Clients-page control, the audit events and the tests. The routes answer 403 for every client
   until the human turns the role on, so this can ship dark.
3. The Rust CLI, the docs and the version bump.

## Open questions for Ryan

1. Is the Clients-page capability (option D), for 8 hours or 7 days and held in memory only, the model you want?
2. Should `last_source` be exact by default with an option to mask it, or masked by default?
3. For a credential with TLS verification off: flag it as needing attention without saying "off" (recommended), or
   report the mode plainly?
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
