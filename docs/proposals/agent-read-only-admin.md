# Proposal: read-only admin access for agents (`asb admin`, `/v1/admin/*`)

Status: **proposal, not built.** Waiting for Ryan's review. Nothing here is implemented.

Ryan's decision on item 362: "We need a read-only administrative access to asb for agents, so that you can find
information you need to maintain and improve the product, without creating new security risks or being able to work
around human approval."

## Problem

Today an agent that maintains the broker cannot answer basic operational questions from its own client:

- "Which machines run asb, and which need the 1.4 upgrade?" The Clients tab has the answer (`ClientStore.rows()` in
  `secret_broker/clients.py`, rendered by `clientspage.section()`), but no route a client key can call reads it.
- "Is push delivery failing?", "How many requests expired this week?", "Which credentials are still pinned to an old
  certificate?": these are on the approval site's pages or in the full audit log, which only the human sees.

What an agent can read today with its client key:

| Route | What it gives |
|---|---|
| `GET /v1/status` | build sha and time, uptime, catalog counts, backend type and ok, notifier *types*, feature flags (including `auto_approve_max`, see "Existing leak" below), client-list file state |
| `GET /v1/secrets[?host=]` | credential names, `{{VAR}}` names, allowed hosts, an ssh key's public key |
| `GET /v1/machines` | the machine-names map |
| `GET /v1/audit`, `/v1/audit/verify` | its **own** events only, through the `audit_api.WHITELIST`; policy and approver events are `HIDDEN` |
| `GET /v1/requests/<id>`, `/v1/sessions/<id>`, plan routes | its own requests, sessions and plans |

Everything else is on the approval listener behind the sign-in proxy, identity header and CSRF.

## Goals

- A maintenance agent can read a fixed set of **operational views**: the client inventory, broker health and a config
  summary, credential metadata, delivery health, audit error rates across clients, and request-queue counts.
- Nothing in any view helps an agent get a request approved more easily, choose a credential or shape a request so it
  auto-approves, or time a request for when nobody is looking.
- No secret value, secret hash, token or approval-capable identifier is ever in a view.
- The role can only read. It cannot approve, deny, change policy, store, enroll, rename, revoke or grant. This is
  enforced by the route and by what the handler module can reach, not only by the CLI.
- Only the human turns the role on, per client, for a bounded time, and every read is audited as its own event.

## Non-goals

- Any write, even a "safe" one (a proposal, an acknowledgement, a flush). Agents already have proposal paths
  (`/v1/machines/propose`, rules and guidance proposals) that go through the normal approval flow.
- Giving agents the human history page, request details, URLs, argv or bodies of *other* clients' requests.
- Replacing the human's admin UI. The Clients, Settings and History pages stay the authority.
- Remote access to `clients.json`, `audit.jsonl` or the data volume. Views are computed in the broker.

## Threat model in one paragraph

Assume the agent holding the admin-read role is compromised or prompt-injected. It will read every view and try to
use what it learns to (a) get a request approved without a human, or through a weaker path (grant, rule, plan,
YOLO, auto-approve), (b) impersonate or target another client, (c) learn when the human is away so a prompt is
more likely to be rubber-stamped or ignored, or (d) map the network for lateral movement. The design answers (a) and
(c) by leaving policy, risk and presence out of every view, (b) by leaving out every authenticator and id that
authenticates, and (d) by scoping, expiring, rate limiting and surfacing the role (see "Network map risk").

## The views

Each view is an explicit allowlist: a field not listed here is not returned, the same rule as
`audit_api.WHITELIST`. Every string is cleaned and capped (ASCII printable, fixed maximum length). Times are ISO-8601
UTC. Counts are integers. Each response carries `generated_at` and `view`.

### 1. Clients: `GET /v1/admin/clients` (`asb admin clients`)

One row per enrolled client, newest first, including disabled and revoked rows (revoked rows are kept until the human
removes them; the state is needed for a clean inventory).

| Shown | Source | Why |
|---|---|---|
| `name` | record `name` | the handle a human uses |
| `state` | `active` / `disabled` / `revoked` | inventory |
| `version` | `client_version` via `clientver.label()` (`unknown` when not reported) | the upgrade question |
| `outdated` | `clientver.outdated(version, threshold)`: true / false / null | same mark as the Clients tab |
| `threshold` | `clientver.threshold(clients.min_version)` (once, at the top level) | what "outdated" is measured against |
| `last_seen` | `last_seen` (null = never) | liveness |
| `last_source` | `last_source` (the peer address of the last authenticated request) | finding the machine |
| `claim` | `claim` (the unverified `user@host` from `asb enroll`) | finding the machine; labelled `unverified` |
| `created` | `created` | age |
| `self` | true on the caller's own row | convenience |

Left out, and why:

| Left out | Why |
|---|---|
| `hash` | the SHA-256 of the client secret. Not a credential by itself, but an offline guess target and never needed |
| `id` (`c-xxxxxxxx`) | ids scope rules and grants (`clients.parse_scope`); an agent has no use for another client's id and it would let it read rule scopes elsewhere. Rows are keyed by name |
| `approved_by`, `revoked_by`, `disabled_by` | human identities (the `allowed_user` and `app:` users); not needed to maintain the product |
| `enrolled_from` | the enrollment source address; `last_source` answers "where is it" and this adds history only |
| `revoked_at`, `disabled_at` | state is enough; the times correlate with human activity |
| `requests` (count) | per-client activity volume is covered, coarser, by view 5 |
| per-client overrides (`auto_max`, `never_auto`, `auto_modes`, the ceiling text) | approval policy (see "Never shown") |
| the client's rules (`rule_rows`) | approval policy |
| pending enrollments (name, claim, source, code) | the confirmation code is what the human matches; an agent that saw it could coach a victim through a phishing enrollment. Only a count is shown, in view 6 |
| admin-read role state of other clients | which other agents hold the role is approval context; only `self` is shown |

### 2. Broker: `GET /v1/admin/broker` (`asb admin broker`)

Health and a config *summary*: what is configured and whether it works, never where it points.

| Shown | Source |
|---|---|
| `version`, `build_time`, `started_at`, `uptime_s` | as in `/v1/status` |
| `latest_client_version` | `clientver.expected(...)` (what clients are told) |
| `backend`: `type`, `ok`, `last_error_class` | `backend.kind`, `_backend_ok`; `last_error_class` is new: the class name of the last backend error (never its text), recorded where `_backend_ok` is set false |
| `catalog`: `count`, `invalid_count`, `loaded_at` | `_catalog_stats`, `_catalog_at` |
| `notify`: list of `{type, configured}` | notifier types from `cfg.notify` (`ticker`, `telegram`, `webpush`, `apns`); no URLs, chat ids, device names, keys |
| `listeners`: `client` and `approval`, each `{port, up}` | `client_port`, `approval_port` and whether the listener thread is serving (the broker speaks plain HTTP behind the proxy, so there is no TLS state to report) |
| `trusted`: `{approval_peers: N, approval_proxies: N, proxy_secret: bool}` | counts and presence only |
| `features`: the boolean feature flags of `/v1/status` **minus** `auto_approve_max` | `status()["features"]` |
| `files`: `{clients, grants, machines, servers, auto_rules, ssh_rules}` each `ok` / `unreadable` / `unsaved` | each store's `unreadable` / `unsaved()` flags |
| `config_warnings`: count and fixed codes | `deprecation_warnings()` and other startup warnings, as fixed codes, never the config text |

Left out: `allowed_user`, `identity_header`, `approve_base_url`, OIDC issuer and `client_id`, the vault
`server_url` / organization / collection, every `*_file` path, HA URL and device, Telegram chat id, web push
subscriptions and VAPID keys, APNs key id and team, the CIDRs in `approval_trusted_peers` /
`approval_trusted_proxies`, destination-guard lists, `auto_approve_max`, every `clients.*` override, grant, plan,
session and sudo/exec limits that are policy (the session TTL/call maxima that `/v1/status` already returns are
allowed), and anything about YOLO.

### 3. Credentials: `GET /v1/admin/credentials` (`asb admin credentials [NAME]`)

Metadata from the catalog (`Broker._entry` output), the broker's own internal secrets excluded as in `available()`.

| Shown | Source |
|---|---|
| `name` | catalog key |
| `kind` | `http` / `ssh` / `oauth2` / `login` / `keys` (the stored kind) |
| `vars` | the `{{VAR}}` names (already in `/v1/secrets`) |
| `allowed_hosts` | (already in `/v1/secrets`) |
| `tls`: `{mode, pins}` | `mode` is `ca` (default chain), `pinned` or `off` (`tls_verify: false`); `pins` are the sha256 fingerprints from `tls_fingerprint` (`tlspin.pin_list`) |
| `ssh`: `{public_key_fingerprint, key_type}` | for ssh credentials; the public key is already in `/v1/secrets` |
| `created_by_agent` | `not _human` (made by a store or credential request) |
| `created` | the `created` metadata when present |
| `guidance_invalid` | true when the stored guidance failed to parse (a maintenance fact, not the guidance itself) |
| `ws`, `oauth2`: booleans | whether it has a WebSocket or OAuth2 configuration, nothing from it |

Left out: every value and vault field; the vault item name and field mapping (`_item`, `vars[*].item/field`);
`approval` (`prompt` / `auto`), `auto_modes`, `standing`, `auto_rules`, `ssh_rules`, `ssh_hosts` (the allowed-server
policy of a key), sensitivity and any risk text; `aliases` (the audit already hides former names); OAuth2 token and
authorization endpoints and variable roles; the WebSocket handshake template and origin; guidance text; and
`credential_bindings()` (grants, always-approvals, plans, sessions per credential), because which credential has a
live grant is exactly the "weaker path" an agent must not see.

### 4. Delivery: `GET /v1/admin/delivery` (`asb admin delivery`)

This is the view with the most tension: today's audit hides `notify_failed`, `webpush_send_failed`,
`apns_send_failed`, `telegram_poll_error`, `approver_app_silent` and friends because they tell when the approver is
present or unreachable ("it could time requests for when nobody looks"). The view keeps them useful for maintenance
and useless for timing:

| Shown | Rule |
|---|---|
| per notifier type: `sent`, `failed`, `failure_classes` (`{class: count}`) | counts in **closed hourly buckets** for the last 7 days; the current hour is never included |
| `last_failure_bucket` per type | the hour bucket, not the time |
| `subscriptions` per type: `ok` / `none` / `errors` | a coarse state (for example web push has 0 subscriptions), never a count of devices |

Left out: every per-request event (`notified`, `notify_held`, `notify_released`, `notify_display_ack`,
`push_confirmed`, `push_unconfirmed`), approver-app check-ins (`approver_app_connected`, `approver_app_silent`), device
names and ids, anything in the current hour, and any field that lets a read be joined to one request. The hour delay
and bucketing is the argument for why this does not reintroduce the presence leak: an agent learns "web push failed 14
times yesterday between 14:00 and 15:00", which a maintainer needs, not "the approver's phone is offline now".

### 5. Audit rates: `GET /v1/admin/audit-rates?days=N` (`asb admin audit-rates`)

Aggregates over the whole audit log, all clients, for up to 30 days, in closed daily buckets (hourly for the last 48
hours, current hour excluded).

| Shown | Rule |
|---|---|
| rows of `{bucket, client, event, count}` | `event` is drawn **only** from the agent-visible set (`audit_api.WHITELIST` keys) plus `client_auth_failed` and `client_disabled_denied` as counts without peer or client id |
| `error_classes` for `failed` and `http_failed` | the same `audit_api.error_class()` reduction the agent audit uses |
| `upstream_status` histogram for `http_executed` | status codes in classes (2xx, 3xx, 4xx, 5xx) |
| `client` | the client **name**; `legacy` history shows as `shared key (removed)` |

Left out: every `HIDDEN` event type (as events or counts; a count of `auto_rule_used` or `grant_used` is policy), URLs,
argv, hosts, credential names per client (a per-client per-credential matrix is a map of who uses what, so credential
names appear only in a separate total-per-credential table with no client column), approver and channel (even
though the agent sees them on its own events, the split between channels across clients tracks presence), peers and
client ids. `approved` is reported as one number with no split by path (human, grant, rule, plan, auto), so the
view says nothing an agent can use to find the auto path.

### 6. Queue: `GET /v1/admin/queue` (`asb admin queue`)

| Shown | Rule |
|---|---|
| `pending_total` | requests in `pending` / `deciding`, all clients |
| `pending_by_mode` | counts per mode (`http`, `env`, `exec`, ...) |
| `oldest_pending_bucket` | rounded to 5 minutes |
| `expired` | closed daily counts, last 7 days, per mode |
| `enrollments_pending` | a count (view 1 explains why not the cards) |
| `proposals_pending` | counts for machine, guidance and rules proposals |

Left out: request ids, names, client, purpose, URL, approver, whether a human was notified, time to decision. A
pending request exists only when a human is asked, so the *identity* of a pending request would tell which requests
prompt; a total does not (any agent already learns whether its own request prompted by polling it).

## Never shown, and why

1. **Secret values and anything that decrypts or reconstructs one**: values, vault fields, masking state, download
   tickets, OAuth2 refresh or access tokens, the summary key.
2. **Authenticators**: client secret hashes, enrollment ids and confirmation codes, session ids of other clients,
   plan ids, approval-link tokens, CSRF tokens, OIDC tokens, sudo tickets, push endpoints and VAPID/APNs keys. Each
   either authenticates as something or helps phish a human.
3. **Approval policy and risk**: `approval` and `auto_modes` per credential, `auto_approve_max`, per-client overrides,
   standing (Always) approvals, timed grants, rules (auto, ssh, exec read-only lists), plans of other clients, YOLO
   state, risk verdicts, scores and reasons, guidance, and the split of approvals by path. The standing rule of
   `audit_api` is kept unchanged: *what the agent can see must not reveal which secrets auto-approve, risk verdicts or
   reasons, or policy, so the agent cannot favor credentials that skip the prompt.* An admin-read agent is still an
   agent that also makes requests; there is no argument for relaxing this that survives the compromised-agent model.
   If a maintenance task needs policy, the human reads the Policies page or exports it.
4. **Approver presence and activity**: which pages are open, devices, app check-ins, when notifications were seen or
   held, live delivery state (view 4 is delayed and bucketed for this reason).
5. **Human identities**: `allowed_user`, approvers, `approved_by` / `revoked_by` / `disabled_by`. Not needed.
6. **Other clients' request contents**: URLs, argv, scripts, purposes, hosts per request.
7. **Network topology beyond the inventory**: trusted peer and proxy CIDRs, vault and HA addresses, destination guard
   lists, the server directory's SSH host keys.

### Existing leak found while writing this

`GET /v1/status` returns `features.auto_approve_max` to every client. That is the global auto-approve ceiling, which
is approval policy by the rule above. This proposal leaves it out of the admin view, and suggests a separate small
change to drop it from `/v1/status` too (the CLI does not use it; `asb status` can show `auto-approve: configured`
or nothing). Filed as bead agent-secret-broker-89s so it can be decided on its own.

## Access model

Three options were considered:

| Option | For | Against |
|---|---|---|
| A. Per-read approval (a card per `asb admin ...`) | strongest per-use control | a maintenance task reads several views; a card per read trains the human to press Approve, which weakens every other card. The views are read-only and redacted, so the card adds friction without adding much safety |
| B. A per-session timed grant, requested by the agent | self-service | reuses the grant machinery, which is approval policy; it would put "admin read" next to credential grants and invite scope creep (grants of grants) |
| **C. A per-client capability the human turns on, with an expiry** | the human chooses which machine is the maintenance agent and for how long; no cards; easy to see and revoke | one more control on the Clients page |

**Recommendation: C.** The Clients tab gets an "Admin read" control per active client: *Off* (default), *8 hours*,
*7 days*, *until turned off*. It is an approval-site action like rename or disable (identity header + CSRF, audited as
`client_admin_read_set` with the duration, HIDDEN from agents). The record gains `admin_read_until` (epoch, or
`"always"`, or absent). It is cleared on disable, revoke and remove, and turning it on is refused for a disabled or
revoked client.

An agent can *ask* for it with `asb admin request --for "why" [--hours 8]`, which creates an ordinary approval card
(new request mode `admin_read`, no names, never auto-approvable: excluded from grants, rules, plans, YOLO and
`auto_approve_max` the same way enrollment is kept out of the request machinery). Approving the card sets
`admin_read_until`, capped at 7 days. This is optional; the Clients-page control is the primary path and the design
works without the request mode.

There is no route, approver-app endpoint or proposal type that lets a client set the capability on itself or on
another client.

### Read-only, enforced at the route

1. **One dispatcher.** In the client handler (`broker.py` `client_handler`), `/v1/admin/` is matched before any
   other client route, after `_authed()`. A POST on `/v1/admin/*` returns 405 with no body
   read, in `do_POST`; the handler has no `do_PUT`, `do_DELETE` or `do_PATCH` today (so `BaseHTTPRequestHandler` answers
   501), and that stays true: a test pins that those methods never reach `admin_api`.
2. **Capability check in the broker, not the CLI.** `admin_api.handle(h, broker, path, query)` calls
   `broker.clients.admin_read_ok(client_id)`, which is true only for an `active` client whose `admin_read_until` is in
   the future (or `always`) and not in the in-process revoked set. Otherwise 403 `{"error": "admin read is not
   enabled for this client", "code": "admin_read_off"}`; the same fixed answer whatever the reason.
3. **A read-only facade.** `admin_api` does not receive the `Broker`. It receives an `AdminSnapshot` built by the
   broker for that one call: plain dicts and lists already projected through the view allowlists, produced by
   `Broker.admin_snapshot(view)`. The handler module imports nothing that mutates (no `ClientStore`, grants, rules,
   plans, machines, vault or backend), and a test enforces that by inspecting its imports and the names it reads.
4. **Allowlists as data.** `admin_api.VIEWS = {view: {field: (source, kind)}}`, like `audit_api.WHITELIST`. A field
   not in the table is dropped. A test builds a broker with every kind of record populated, fetches every view, and
   fails if any value in the output matches a secret, hash, token, CIDR, identity or policy marker planted in the
   fixtures.
5. **No side effects on the request path.** The capability is consulted only by `admin_api`. A test proves that a
   client with admin read enabled gets exactly the same decision path, risk, notification and audit for a request as
   the same client without it.
6. **Its own limiter.** 30 admin reads per client per 10 minutes and a response cap (256 KB, the same as
   `/v1/audit`); over the limit is 429 and one audited refusal per window.

## Exposure

### HTTP

| Route | View |
|---|---|
| `GET /v1/admin/clients` | 1 |
| `GET /v1/admin/broker` | 2 |
| `GET /v1/admin/credentials[?name=N]` | 3 |
| `GET /v1/admin/delivery` | 4 |
| `GET /v1/admin/audit-rates?days=N` | 5 |
| `GET /v1/admin/queue` | 6 |
| `GET /v1/admin` | the list of views and the caller's own `admin_read_until` (this one works with the role off, so an agent can tell why it is refused) |

JSON only, `Cache-Control: no-store`, no HTML.

### CLI, Python `client/asb` and Rust `crates/asb-cli` in parity

```
asb admin                      # role state and the views
asb admin clients [--outdated] [--json]
asb admin broker [--json]
asb admin credentials [NAME] [--json]
asb admin delivery [--json]
asb admin audit-rates [--days N] [--json]
asb admin queue [--json]
asb admin request --for "why" [--hours 8]     # optional: an approval card for the role
```

Text output is a table per view; `--json` passes the broker's JSON through. Exit codes follow the existing scheme:
the 403 `admin_read_off` is the "denied" code, 429 the rate-limit code. The Rust CLI gets a `cmd_admin.rs`, and the
command is not added to `tests/rust_cli_known_gaps.txt`: both CLIs ship it together. `asb guide` and
`docs/cli.md` / `docs/reference.md` get a section.

### Audit

Every read is its own event, `admin_read`, with `{view, client_id, client_name, peer, rows, truncated}` (and
`name` for a single credential). It is **whitelisted for the caller's own audit view** (the agent may see its own
reads: `view`, `rows`) and shown in full on the human history page. Refusals are `admin_read_refused` with a
reason class (`off`, `rate`, `method`, `view`), also whitelisted for the caller. Turning the role on or off is
`client_admin_read_set` / `client_admin_read_expired`, HIDDEN (approval context, like the other client-admin events).
The audit-rates view itself does not count `admin_read` events of other clients per client (it would reveal which
clients hold the role); it counts them in a total.

## Network map risk

The clients view plus `allowed_hosts` in the credentials view is a partial map: every machine's last address and
`user@host` claim, and every host the broker holds a credential for. One compromised admin-read client gets that. The
design limits it:

- **Who**: off by default, per client, turned on only by the human; one maintenance machine, not every agent.
- **How long**: 8 hours or 7 days by default choices; expiry is checked on every read; cleared by disable or revoke.
- **How much**: no per-client credential usage, no request contents, no CIDRs, no SSH host keys, no vault or HA
  addresses, no enrollment source history. Credential hosts were already visible to every client via `/v1/secrets`.
- **How often**: a dedicated rate limit, so a scraper cannot poll `last_source` to track machines moving.
- **Visible**: the Clients tab shows, on the client that holds the role, "admin read until ..." and the time of its
  last admin read; the History page lists each `admin_read`; an expiry or a first read after it was turned on sends
  nothing (no notification noise), but a burst of refusals is audited.
- **Optional hardening**, if Ryan wants it: `clients.admin_read.mask_sources: true` shows `last_source` as a /24
  (IPv4) or /64 (IPv6). That still answers "which network is it on" for the upgrade task but not the exact address.

The residual risk is stated plainly: an attacker who owns the one admin-read agent learns which machines run asb and
roughly where. It does not gain any way to get a request approved, because nothing here touches approval and none of
the policy is visible.

## Test plan

Unit and handler tests (Python, in `tests/`):

1. `test_admin_api_routes.py`: each `/v1/admin/*` view returns 403 `admin_read_off` for a client without the role,
   for an expired role, for a disabled or revoked client, and for the role of a different client; 200 with it.
   POST on every admin path returns 405 without reading the body, and PUT / DELETE / PATCH never reach the handler; an unknown view is 404;
   `/v1/admin` answers with the role off.
2. `test_admin_views_allowlist.py`: every view's output keys equal its `VIEWS` entry exactly; a field added to a
   source record (a new client field, a new credential metadata key) does not appear until it is listed.
3. `test_admin_no_leak.py`: fixtures plant distinctive markers in every secret value, client secret hash, session and
   plan id, enrollment code, CSRF token, OIDC token, allowed_user, approver name, trusted CIDR, vault URL, HA URL,
   Telegram chat id, guidance text, alias, auto rule, grant, standing approval, YOLO state, risk reason and
   `auto_approve_max`; every view is fetched with every parameter; no marker appears in any response or in the
   `admin_read` audit record.
4. `test_admin_no_policy_signal.py`: two brokers identical except that one credential auto-approves (and, separately,
   has a timed grant, a rule, a plan, YOLO on) produce byte-identical credentials, audit-rates and queue views after
   the same traffic, modulo counts of the fixed event set.
5. `test_admin_delivery_delay.py`: a delivery failure in the current hour is not visible; it appears after the hour
   closes, as a bucket count with its class.
6. `test_admin_request_path_unchanged.py`: the same request from a client with and without the role produces the
   same risk assessment, decision path, notifications and audit (except the role itself).
7. `test_admin_capability.py`: the Clients page control (identity + CSRF; missing CSRF refused), the durations, the
   7-day cap, clearing on disable / revoke / remove, refusal for disabled / revoked, persistence in `clients.json`
   across restart, the in-process revoked set winning over a stale file.
8. `test_admin_request_card.py` (if the optional mode is built): the card appears, is never auto-approved by grants,
   rules, plans, YOLO or `auto_approve_max`, and approving it sets the expiry.
9. `test_admin_audit_events.py`: every read writes one `admin_read`; the caller's `/v1/audit` shows its own reads with
   only `view` and `rows`; `client_admin_read_set` is in `HIDDEN`; the existing test that forces every emitted event
   into WHITELIST or HIDDEN passes with the new events.
10. `test_admin_rate_limit.py`: the 31st read in the window is 429 and audited once.
11. `test_admin_facade.py`: `admin_api` imports no mutating module and never receives the `Broker` object
    (an import and attribute check, in the style of the existing structure tests).

CLI tests:

12. `test_cli_admin.py` against a test broker: each subcommand's text and `--json` output, `--outdated` filtering, the
    exit code for `admin_read_off` and for 429. Run against both CLIs with `tools/run_tests_against_rust_cli.py`, with
    no entries added to `tests/rust_cli_known_gaps.txt`; `test_cli_text_sync.py` covers the help text.

Manual, before deploy (by Ryan, on the test broker, not production):

13. Turn the role on for one client, run each `asb admin` view, compare `asb admin clients` with the Clients tab, and
    check History shows each read.

## Rollout

1. Drop `auto_approve_max` from `/v1/status` (separate small PR, its own bead).
2. Server: `admin_api.py`, the snapshot builder, the capability on `ClientStore`, the Clients-page control, audit
   events and the tests above. The routes 403 for everyone until the human turns the role on, so it can ship dark.
3. Both CLIs, docs (`docs/cli.md`, `docs/reference.md`, `asb guide`), and a CLI version bump so
   `LATEST_CLIENT_VERSION` follows the usual three-way pin.
4. Optional: the `admin_read` request mode and `mask_sources`.

## Open questions for Ryan

1. Is the Clients-page capability with an expiry (option C) the model you want, and should "until turned off" be
   offered at all, or only 8 hours and 7 days?
2. Should `last_source` be exact by default, or masked to a /24 or /64 with an option to show it in full?
3. Do you want the optional `asb admin request` card, or only the Clients-page control?
4. Is it all right to drop `auto_approve_max` from `/v1/status`?
