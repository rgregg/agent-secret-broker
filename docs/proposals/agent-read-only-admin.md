# Proposal: read-only admin access for agents (`asb admin`, `/v1/admin/*`)

Status: **approved and built** (2027-01-01). Ryan approved revision 4.4 with the four answers under "Decisions"
below; "As built" lists where the implementation differs from this text. User docs:
[reference.md](../reference.md#admin-read-read-only-admin-views-for-an-agent) and [cli.md](../cli.md#admin-read).

Ryan's decision on item 362: "We need a read-only administrative access to asb for agents, so that you can find
information you need to maintain and improve the product, without creating new security risks or being able to work
around human approval."

This is revision 4. Three read-only reviews by antigravity (agy) shaped it; "Review history" at the end says what each
one changed. The main lesson is in "The boundary" below: after three rounds of patching counts, revision 4 draws the
line in a different place.

## Problem

An agent that maintains the broker cannot answer basic operational questions from its own client:

- "Which machines run asb, and which need the 1.4 upgrade?" The Clients tab has the answer (`ClientStore.rows()` in
  `secret_broker/clients.py`, rendered by `clientspage.section()`), but no route a client key can call reads it.
- "Is the backend healthy? Which credentials are pinned to a certificate that is about to change? Are other clients
  sending malformed requests after an upgrade?": these are on the approval site or in the full audit log, which only
  the human sees.

What an agent can read today with its client key:

| Route | What it gives |
|---|---|
| `GET /v1/status` | build sha and time, uptime, catalog counts, backend type and ok, notifier *types*, features (including `auto_approve_max`, see "Existing leak"), client-list file state |
| `GET /v1/secrets[?host=]` | credential names, `{{VAR}}` names, allowed hosts, an ssh key's public key |
| `GET /v1/machines` | the machine-names map, and the live number of staged machine proposals |
| `GET /v1/audit`, `/v1/audit/verify` | its **own** events only, through `audit_api.WHITELIST`; policy and approver events are `HIDDEN` |
| `GET /v1/requests/<id>`, `/v1/sessions/<id>`, plan routes | its own requests, sessions and plans |

Everything else is on the approval listener, behind the sign-in proxy, the identity header and CSRF.

## Goals

- A maintenance agent can read a fixed set of **operational views**: the client inventory, broker health and a
  config summary, credential metadata, and input and authentication failures across clients.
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
- Live operational telemetry. An agent debugging something *right now* uses its own `/v1/audit`.
- Remote access to `clients.json`, `audit.jsonl` or the data volume.

## Threat model

Assume the agent holding the admin-read role is compromised or prompt-injected. It reads every view, as often as the
limiter allows, and combines views with each other and with what it can already see. It tries to:

- (a) get a request approved without a human, or through a weaker path (Always approval, timed grant, auto, SSH,
  exec read-only or `ws_allow` rule, plan, YOLO, `approval: allow`, the auto-approve ceiling);
- (b) impersonate or target another client, or phish the human;
- (c) learn when the human is away or unreachable, so a prompt is more likely to be rubber-stamped, missed or expire;
- (d) map the network for lateral movement.

## The boundary

Revisions 1 to 3 tried to show aggregate request outcomes (delivery failures, expiries, pending counts, upstream
failures) in delayed, bucketed or yes/no form. Each review found a way to recover policy or presence from them:

- a notification is sent only when a human is asked, so any delivery count or flag follows prompted requests;
- only prompted requests can be denied, expire or wait;
- only released requests reach the upstream or fail at release, so upstream classes and release failures follow
  approval;
- even `requested` is not neutral: a `ws_allow` frame and a plan that `plans.deny_secrets` refuses emit none.

So revision 4 draws the line at the approval decision itself:

> **An agent view may contain only facts that are fixed before any approval decision is made, or that do not depend
> on one.**

That allows:

- **Configuration and inventory**: clients, broker build and settings that are not policy, and credential metadata.
  None of it changes with how a request is decided.
- **Failures that happen before policy is consulted**: authentication failures,
  and `rejected` records whose reason is a plain input error found during validation (a bad URL, a host the
  credential does not allow, an unknown placeholder or credential). The same request gets the same
  refusal whatever the policy says, and the human is never involved.

It excludes, for agents, everything that happens at or after the decision: notifications and their delivery,
approvals, denials, expiries, waiting and stuck requests, releases, upstream results and release failures. Those
are real maintenance signals. They go to a **human-side "Health" panel** (see "Human-side health"), and an agent
that needs them asks the human. The task asked for "delivery and notification failures" and "pending and expired
request counts"; this design gives them to the human, not to the agent, and says why.

The rule is checkable. Test 4 runs pairs of brokers that differ only in policy, and the same traffic against both,
including denials, expiries and a broken notification transport on the prompting one. Every agent view must be
byte-identical across each pair. Under revision 4, that holds by construction.

## Cross-cutting rules

- **Allowlists as data.** `admin_api.VIEWS = {view: {field: (source, kind)}}`, like `audit_api.WHITELIST`. A field not
  in the table is dropped. Every view, including `features`, is an allowlist: nothing is built as "a broker dict minus
  a denylist".
- **Cleaned values, fixed classes.** Strings are printable ASCII and capped; times are ISO-8601 UTC. No free text from
  an audit record reaches a view. A reason or error is mapped through a fixed table first, and a record whose text is
  not in the table is **not counted at all** (deny by default, not an `other` bucket). Many `rejected` reasons are
  built with `httpcheck.clip(e)` from text that names hosts, credentials, placeholders, OAuth2 variable roles,
  denial cooldowns and plan policy, so this rule matters.
- **Completed days only for anything from the audit log.** Views built from the audit log cover **completed UTC
  days**, never today.
- **Rows are lists.** Client names are not unique across active and revoked rows (`ClientStore.name_in_use` ignores
  revoked rows), so rows are lists with `state`, never maps keyed by name.

## The views

Each response carries `view` and `generated_at`. View 4 also carries `through` (the last completed day).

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
| `backend.type` | `backend.kind` |
| `notify` | the notifier types configured (`ticker`, `telegram`, `webpush`, `apns`), built as `status()` builds them (from `cfg.notify`, or `ticker` for a legacy `ha_url`-only config). Configuration only, no health |
| `features` | an explicit allowlist of the boolean flags in `status()["features"]`: `ha_hook`, `ssh`, `webpush_actions`, `guidance_proposals`, `credential_requests`, `sudo`, `exec`, `plans`, `client_enrollment`, `http_sessions.enabled`, `ws_sessions.enabled`. These are the same for every request and are already on `/v1/status` |
| `files.clients` | `ok` / `unreadable` / `unsaved`. Only `ClientStore` has these flags today; other stores are added only when they gain them |

Left out:
- `auto_approve_max`, and `timed_grants` (whether grants exist is approval policy).
- Session and ws limits beyond `enabled`: they are already on `/v1/status` and not needed here.
- `allowed_user`, `identity_header`, `approve_base_url`, and the OIDC issuer and `client_id`.
- The vault `server_url`, organization and collection, and every `*_file` path.
- The HA URL and device, the Telegram chat id, web push subscriptions and VAPID keys, and the APNs key id and team.
- Any notifier health: send failures, `telegram_poll_error`, subscription state. Whether the approver can be reached
  is presence (see "Human-side health").
- `backend.ok` and the catalog stats (`count`, `invalid`, `adopted`, `loaded_at`). `_refresh_if()` sets them, and
  plan submissions (after the per-client plan check), approved ws-session opens and the session sweeper (only while
  sessions are open) all start it. They therefore move with approval. `/v1/status` keeps giving them as today, and
  the admin view does not repeat them; bead `agent-secret-broker-89s` notes them as weak existing signals.
- Backend error history. `backend_error` is logged only by `warm_backend()`, which `create()` calls after the
  pending-cap and denial-cooldown checks. `catalog_error` also comes from refreshes that requests, approved sessions,
  plans and the human's Credentials-tab edits start. Both therefore depend on approval, so the history goes to the
  Health panel.
- The listener ports. The agent already knows the client port, and the approval port is one of the destination
  guard's protected `own_ports`.
- `approval_trusted_peers` and `approval_trusted_proxies` (not even their counts), and whether a proxy secret is set.
- `trust_warnings()` and `deprecation_warnings()`: they name approval-listener weaknesses, such as trusting any peer,
  and some carry CIDRs.
- Destination-guard lists, and everything about YOLO.

### 3. Credentials: `GET /v1/admin/credentials[?name=N]` (`asb admin credentials [NAME]`)

Metadata from the catalog (`Broker._entry` output), with the broker's internal secrets left out as in `available()`.
`?name=` takes a current name only: an alias or an internal secret gets the same 404 as an unknown name.

| Shown | Source |
|---|---|
| `name` | catalog key |
| `kind` | derived: `ssh` when `ssh`, `oauth2` when `_oauth2` is set, `websocket` when `_ws` is set, else `http` (the catalog stores no kind field) |
| `vars` | exactly what `available()` returns: the `{{VAR}}` names, and `[]` for an ssh key (its catalog `vars` holds the internal private-key variable, which is never listed) |
| `allowed_hosts` | already in `/v1/secrets` |
| `tls_pins` | the sha256 fingerprints from `tls_fingerprint` (`tlspin.pin_list`), or `[]` |
| `ssh_fingerprint` | `sshkey.fingerprint(sshkey.blob_from_line(ssh_public_key))` (the public key is already in `/v1/secrets`) |

Left out:
- Every value and vault field, and the vault item and field mapping (`_item`, `vars[*].item/field`).
- `approval` (`prompt` / `allow`), `auto_modes`, `standing`, `auto_rules`, `ssh_rules`, `ssh_hosts` and `ws_allow`.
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
  with a network position which upstreams it can intercept. Any separate flag for that state would be the same fact
  under another name, so there is none; the Credentials tab shows it to the human.

### 4. Input failures: `GET /v1/admin/failures[?days=N]` (`asb admin failures [--days N]`)

Requests the broker refused before policy was consulted, across all clients, per completed day, up to 30 days. This
is the cross-client failure view the boundary allows: "after the 1.4 rollout, `build-01` keeps sending a placeholder
the credential does not have", or "a client is failing authentication every day".

| Shown | Rule |
|---|---|
| `by_client`: rows of `{day, client, classes}` | `classes` is `{class: count}` over `rejected` records of an allowed mode whose reason maps through the validation table; `client` is the name. Each record counts once (these records carry no request id) |
| `by_credential`: rows of `{day, credential, classes}` | the same records, for those that name exactly one credential, with no client column (a client-by-credential matrix is a map of who uses what). Filtered **at read time** against the live catalog, without internal secrets: a name that has since become an alias, been deleted or been made an internal secret drops out at once, even though the rollup still holds it |
| `auth`: rows of `{day, client_auth_failed, client_disabled_denied}` | totals only: no peer, no client, no client id |

The **validation table** maps `rejected` reasons that are raised by request validation, before any approval policy
is read, to classes such as `bad_url`, `host_not_allowed`, `unknown_var`, `unknown_credential` and `bad_field`. The
build pins each entry to a real raise site that logs `rejected`, and a test makes sure each one fires before the
policy read. An entry with no such site is left out: for example, `bad mode` and the 413 size refusals in
`do_POST` write no audit record at all. Two more rules apply:
- **Internal secrets look unknown.** A request that names an internal secret is logged as `rejected` with
  `unknown secret name`, exactly like a name that does not exist (and, separately, as the HIDDEN
  `internal_secret_refused`). View 4 counts it as `unknown_credential` in `by_client`, the same as a nonexistent
  name. If it were dropped, an agent could probe a name and see tomorrow whether it was counted.
- **Only an allowlist of modes.** View 4 counts `rejected` records only for `mode` `http`, `env` and `session`.
  Every other mode is left out, because in each of them a policy check runs before at least one validation error:
  `sudo_mod.check_allowed()` and `exec_mod.check_allowed()` (the `exec.clients` / `sudo.clients` lists),
  `plan_client_ok()` and the per-credential plan checks (even `plan: invalid` comes after them), and the
  per-credential `ssh_agent: "off"` check in `_validate_ssh_sign`, which turns a malformed signing request into the
  HIDDEN `ssh_sign_refused`. Store, credential, guidance, rules and ws-message records are left out too. A mode is
  added to the list only with a test-4 pair that proves its validation comes first.
- **One class for every unknown-name text, by prefix.** While `_backend_ok` is false, `unknown secret name` gains
  one of two suffixes about the backend's health (`broker.py` has one wording, `sessions.py` and `wssessions.py`
  another). Any reason that *starts with* `unknown secret name` maps to `unknown_credential`, so a refresh that
  approval started cannot change view 4 through the suffix.

- **No `bad_request`.** `do_POST` logs `bad_request` for an exception that escapes `create()`, so it can come after a
  policy check. For example, a non-string `data_b64` in an `ssh_sign` request raises `TypeError` after the
  `ssh_agent: "off"` check. The record carries no mode, so it cannot be filtered, and it is not counted.

Every other reason is dropped, including:
- denial cooldowns (`was denied recently`, `your last rule proposal was denied`);
- pending and session caps, which fire only while requests wait for a human;
- plan policy (`plan: policy`, `plan: client_policy`, `plans.deny_secrets`, a disabled plan feature);
- anything the table does not recognise.

Left out: `requested` counts (request volume depends on policy: a `ws_allow` frame emits none, and an allowed plan
emits one per call); `approved`, `denied`, `expired`, `http_executed`, `http_failed` and `failed` in any form;
upstream status classes; plan, session and ws-session events; every `HIDDEN` event; other clients' `admin_read` and
`admin_read_refused`; and URLs, argv, hosts, approver, channel, peers and ids.

**The rollup.** View 4 reads a daily rollup file kept beside the audit log:
- A background thread builds it from the lines added since its last pass. Each pass is bounded by
  `audit_api.MAX_SCAN_LINES` and `INDEX_WINDOW_BYTES`, and never holds `_lock` or `_cfg_lock`.
- It is written atomically (a temporary file, then rename) with mode `0600`.
- It detects rotation or truncation of the audit log (an inode change or a smaller size) the way `audit_api` and
  `history` do, and then rebuilds.
- A corrupt or unwritable rollup is rebuilt from the log. While it rebuilds, or when the broker has no audit log
  (`audit=None`), view 4 answers `available: false`.
- Tests drive it with a synchronous `rollup.refresh(now)` hook, so completed-day cutoffs work under the fake clock.

A request reads only the rollup and never scans the log. A response over 256 KB drops the oldest days first and sets
`truncated: true`, and the JSON stays valid.

## Human-side health

The signals the boundary keeps from agents are still needed for maintenance, so they go to the human. This is a
follow-up, listed here so the boundary does not lose them. It is not part of the agent feature:

- a "Health" panel on the Settings page: per notifier, send failures by day and class, and `telegram_poll_error`;
  backend and catalog errors by day;
  release failures and upstream 5xx by credential; expired and long-waiting requests by day; proposals waiting more
  than a day;
- the instrumentation it needs. Today the audit does not record a single failed transport beside a working one
  (`notify._deliver` reports only when all fail, and `notify.build()` skips `_deliver` when only one transport is
  configured). A per-transport `notify_transport_failed` event, HIDDEN, logged from `broker.py`, fixes that.

An agent that needs one of these asks the human, who reads the panel. Filed as bead `agent-secret-broker-ytv`.

## Never shown to an agent, and why

1. **Secret values, and anything that reconstructs one**: values, vault fields, masking state, download tickets,
   OAuth2 tokens and the summary key.
2. **Authenticators**: client secret hashes, enrollment ids and confirmation codes, other clients' session and plan
   ids, approval-link tokens, CSRF tokens, OIDC tokens, sudo tickets, push endpoints, and VAPID and APNs keys.
3. **Approval policy and risk.** This covers:
   - `approval` and `auto_modes`, `auto_approve_max`, and whether timed grants are on;
   - per-client overrides, Always approvals, grants, rules (auto, SSH, exec read-only, `ws_allow`) and other
     clients' plans;
   - YOLO state, and risk verdicts, scores and reasons;
   - guidance and whether it is valid;
   - any fact that is decided at or after the approval decision (see "The boundary").

   The standing rule of `audit_api` stays as it is: *what the agent can see must not reveal which secrets
   auto-approve, risk verdicts or reasons, or policy, so the agent cannot favor credentials that skip the prompt.*
   An admin-read agent is still an agent that makes requests, so no argument for relaxing this survives the
   compromised-agent model. If a maintenance task needs policy, the human reads the Policies page.
4. **Approver presence and reachability**: which pages are open, devices, app check-ins, notifications and their
   delivery, and waiting, stuck or expired requests.
5. **Approval-site weaknesses**: trust warnings, the trusted peer and proxy configuration, and whether a proxy secret
   is set.
6. **Human identities**: `allowed_user`, approvers, `approved_by` / `revoked_by` / `disabled_by`, and `created.by`.
7. **Other clients' request contents**: URLs, argv, scripts, purposes, and the hosts of each request.
8. **Network topology beyond the inventory**: CIDRs, vault and HA addresses, destination-guard lists, and the server
   directory's SSH host keys.

### Existing leaks found while writing this

- `GET /v1/status` returns `features.auto_approve_max` (the global auto-approve ceiling) and `features.timed_grants`
  to every client. Both are approval policy by the rule above. The admin view leaves them out, and bead
  `agent-secret-broker-89s` proposes dropping them from `/v1/status` too. `tests/test_e2e.py` asserts
  `auto_approve_max` today (near lines 955 and 2970); those tests would change to assert it is absent.
- `GET /v1/machines` returns the live number of staged machine proposals to every client. It changes when the human
  applies or discards one, so it is a small presence signal. It is noted in the same bead.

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
- Expiry is measured on the monotonic clock (`clock.mono()`, as `YoloState` does), so a wall-clock step back cannot
  stretch the window. It is checked on every read. `_clients_sweeper` deletes expired entries and logs
  `client_admin_read_expired` once; deleting the entry is what stops a repeat.
- Turning it on is refused for a disabled or revoked client.

### Read-only, enforced at the route

The gates run in this order for any path `p` where `p == "/v1/admin" or p.startswith("/v1/admin/")`. `p` is taken
from `urllib.parse.urlsplit(self.path).path`, never from the raw `self.path`:

1. **Existing listener checks, unchanged.** The peer refusal in `parse_request()` and the egress-marker refusal run
   first, as for every client route.
2. **Authentication.** `_authed()`, as for every client route (401 or 403). It reads headers only, never the body.
   For any method other than GET, `close_connection = True` is set *before* `_authed()` runs, so a refused write
   with a body can never leave bytes on a keep-alive socket, whatever the answer.
3. **Limiter.** 30 admin calls per client per 10 minutes, charged for **every** authenticated call on an admin path,
   whatever the method and whether or not the role is on. A client without the role therefore cannot hammer the 403,
   and the index counts too. Over the limit is 429, audited once per window.
4. **Method.** Only GET goes on. Anything else answers 405 without reading the body, and is audited as
   `admin_read_refused` `{reason: method}` with the now-known client. `do_POST` checks the admin prefix before it
   reads anything; `_no_write` (PUT, PATCH, DELETE, which already answer 405 after `_authed()` today) keeps that
   order and adds the limiter and the audit for admin paths. HEAD and OPTIONS have no handler, so
   `BaseHTTPRequestHandler` answers 501 and they never reach `admin_api`. An unauthenticated write stops at gate 2
   and is covered by `client_auth_failed`.
5. **Role.** `broker.clients.admin_read_ok(client_id)` is true only for an `active` client that has a live entry and
   is not in `_revoked`. Otherwise 403 `{"error": "admin read is not enabled for this client", "code":
   "admin_read_off"}`, the same whatever the reason. `admin_read_ok()` only reads. It never deletes an expired entry,
   because the sweeper's deletion is what logs `client_admin_read_expired` exactly once. (`GET /v1/admin` answers
   here with `enabled: false` instead of 403, after checking that it has no query string: `GET /v1/admin?x=1` is 400
   whatever the role.)
6. **View and query.** An unknown view is 404 (`view`), a bad query is 400 (`query`), and an unknown credential name
   is 404 (`not_found`).
7. **Snapshot.** `admin_api` does not receive the `Broker`. It receives an `AdminSnapshot` built by
   `Broker.admin_snapshot(view)`: plain dicts and lists, already projected through `VIEWS`. The builder:
   - copies in-memory state under the existing locks, and never calls `Broker.pending()` or `ClientStore.pending()`
     (they expire entries as they read, changing `_by_id`, `_pending` and `_cooldown` and writing `expired` events);
   - never calls `available()` (which can start a vault refresh), `refresh_catalog()`, `machines.rdns()` or any
     backend read;
   - never reads a file while holding `_lock` or `_cfg_lock`, because the watchdog treats a stuck lock as a dead
     broker.

   View 4 reads only the rollup.

Across all of these:

- **`Cache-Control: no-store` on every response for an admin path**, including the 401 from `_authed()`, the peer
  refusal, the 405s, the 429 and the 403. The simplest way is for `_json()` on the client listener to set it on every
  response: every client API answer is per-caller and dynamic. The 501 for HEAD and OPTIONS comes from the standard
  library, with no body.
- **No side effects on the request path.** Only `admin_api` reads the capability. A test proves that a request from
  a client with the role gets exactly the same risk assessment, decision path, notification and audit as the same
  request without it.
- Responses are capped at 256 KB.

## Exposure

### HTTP

| Route | View |
|---|---|
| `GET /v1/admin` | `{enabled: bool, views: [...]}` and nothing else (no expiry: see below). It answers with the role off, so an agent can tell why it is refused. It goes through the same gates and limiter as every admin route and is audited as `admin_read` with `view: index` |
| `GET /v1/admin/clients` | 1 |
| `GET /v1/admin/broker` | 2 |
| `GET /v1/admin/credentials[?name=N]` | 3 |
| `GET /v1/admin/failures[?days=N]` | 4 |

Responses are JSON only. Unknown views and trailing slashes are 404. Unknown or repeated query parameters, `days`
outside 1 to 30, and non-ASCII values are 400 with a fixed message.

`GET /v1/admin` says only whether the caller holds the role. It gives no expiry, not even a bucket, because by polling
the agent would see the bucket change and work out when the human turned the role on. A client can still notice its
own role switching on or off by polling, to within the limiter's 20 seconds. That tells it the human was on the
Clients page at that moment, and the human usually tells it anyway. Every such poll is an audited `admin_read`, so the
polling shows on the Clients tab.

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
asb admin failures [--days N] [--json]
```

- The command lives in `crates/asb-cli/src/cmd_admin.rs`.
- Text output is one table per view; `--json` passes the broker's JSON through.
- Exit codes are the ones `asb audit` uses (`cmd_audit.rs`): 401, 403 and 429 are all `BROKER` (3). `DENIED` (4)
  stays reserved for a human denying a request or an enrollment, and `SLOW_DOWN` (9) for plans.
- **Rust-only without breaking the Python gates.** This follows the precedent of `asb update --pin-from` (#175) and
  `asb http -o` (#88):
  - `client/asb` gets only the help and guide text for `admin`, marked "Rust asb only", and no implementation. This
    keeps `tools/sync_cli_text.py` and `tests/test_cli_text_sync.py` passing, with the generated
    `crates/asb-cli/text/*` committed.
  - The version bump changes `CLI_VERSION` in `client/asb` as well, because `tests/test_client_versions.py` pins it
    together with the Rust `USER_AGENT` and `LATEST_CLIENT_VERSION`.
  - CLI tests for `asb admin` run the Rust binary directly, under `@unittest.skipUnless(shutil.which("cargo"))`, as
    `tests/test_update_tls_pin.py` does. They never call `python client/asb admin`, so they pass both in the normal
    suite and under `tools/run_tests_against_rust_cli.py`.
- The help and guide text, `docs/cli.md` and `docs/reference.md` each get a section.

### Audit

- `admin_read` `{view, client_id, client_name, peer, rows, truncated, name?}` for every successful read, including
  the index. The caller's own `/v1/audit` shows it with `view` and `rows` only.
- `admin_read_refused` `{client_id, client_name, peer, reason: off | rate | method | view | query | not_found}`, at
  most once per client per reason per window. The caller sees it with `reason` only.
- `client_admin_read_set` and `client_admin_read_expired` are HIDDEN.
- **Where the human sees the reads.** The History page cannot show them as things stand: `History._fold()` keeps
  only events with a request id, and starts rows only on `requested`. So the Clients tab gets an "Admin reads" panel
  on each client that has held the role. It shows the last 50 `admin_read` and `admin_read_refused` events (time,
  view, rows, reason), from a small in-memory ring that the broker fills as it logs them. The full record stays in
  `audit.jsonl`.
- `tests/test_audit_api.py:event_names_in_broker()` scans a fixed list of modules that includes neither `clients.py`
  nor a new `admin_api.py`, so today's "every event is classified" test would not see these events. The build adds
  both modules to that list.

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
   - POST, PUT, PATCH and DELETE with a body, each followed by a second request pipelined on the same connection,
     give 405 with a key and 401 without one. The pipelined request is never answered, and a spy on `rfile` shows
     the body was not read. The test also checks `close_connection` directly, because `client_handler` speaks
     HTTP/1.0 by default and would close the socket anyway;
   - an authenticated refused method is audited with `reason: method` and charged by the limiter;
   - HEAD and OPTIONS give 501 and never reach `admin_api`;
   - a client without the role is charged by the limiter, so its 31st call gives 429, not 403;
   - `/v1/admin?x=1` gives 400 with the role on and off;
   - `/v1/admin/`, `/v1/admin/clients/`, an unknown view, unknown or repeated query parameters, `days` of `0`, `-1`,
     `31` or `abc`, and non-ASCII values give 404 or 400 with fixed text;
   - the egress-marker refusal and the proxy-only peer rules still apply;
   - every admin response, success or error (401, the peer refusal, 403, 404, 400, 405, 429), has
     `Cache-Control: no-store`.
2. **Allowlist** (`test_admin_views_allowlist.py`):
   - every view's keys equal its `VIEWS` entry exactly;
   - a new field on a client record or in credential metadata does not appear until it is listed;
   - `features` contains exactly the listed flags.
3. **No leak** (`test_admin_no_leak.py`):
   - Fixtures plant distinctive markers in:
     - every secret value, client hash, session and plan id, enrollment code, and CSRF and OIDC token;
     - `allowed_user`, approver names, `created.by` (a user name and `policy:auto-create`), `approved_by`,
       `disabled_by`, `revoked_by` and `enrolled_from`;
     - trusted CIDRs, vault and HA URLs, the Telegram chat id, web push endpoints and VAPID keys, and the APNs key id,
       team, device names and ids;
     - guidance text and an invalid guidance, an alias, auto, SSH, exec read-only and `ws_allow` rules, a grant, an
       Always approval, YOLO state, risk reasons, `auto_approve_max` and trust warnings;
     - OAuth2 endpoints and variable roles, the WebSocket handshake and origin, `ssh_hosts`, destination-guard CIDRs
       and own ports, the server directory's host keys, other clients' ids, and another client's admin-read state;
     - `rejected` records carrying another client's host name, a denial-cooldown message naming a credential, an
       internal secret's name, an OAuth2 variable role and `plan: client_policy`.
   - Positive control first: the test asserts that every marker is present in the fixtures and that every view is
     non-empty.
   - Then it fetches every view with every parameter and checks that no marker appears in any response or in the
     `admin_read` record.
4. **The boundary** (`test_admin_no_policy_signal.py`):
   - Pairs of brokers differ only by one of: `approval: allow`, `auto_approve_max`, a timed grant, an Always
     approval, an auto rule, an SSH rule, an exec read-only entry, `ws_allow`, `plans.deny_secrets`, a per-client
     override, YOLO on, or an invalid guidance.
   - Both run the same traffic. It includes requests that are `deciding` when read, routing requests, requests the
     human denies and lets expire (on the broker that prompts), other clients' plans, sessions and ws-sessions with
     allowed and held frames, and a broken notification transport, both as the only transport and beside a working
     one.
   - Every agent view must be **byte-identical** across each pair, with no waiver. Flags that differ by
     configuration and are already public (the `features` entries) are kept the same in both brokers of a pair.
   - The traffic also makes `backend.warm()` and the catalog read fail (so `unknown secret name` takes its suffixes
     in http and session requests), and includes pairs that differ only by `exec.clients` / `sudo.clients`
     membership, by a per-client `plans.enabled`, and by a credential's `ssh_agent: "off"`, each with malformed
     requests of that mode.
   - A control pair that differs in a *validation* fact (a credential's allowed hosts) shows that the test can see a
     difference when there is one.
5. **Delay** (`test_admin_delay.py`): a validation `rejected` record today is not visible; they appear once the UTC day closes. Nothing in view 4 changes between two
   reads on the same day.
6. **Request path unchanged** (`test_admin_request_path_unchanged.py`): the same request from a client with and
   without the role gives the same assessment, decision path, notifications and audit.
7. **Capability** (`test_admin_capability.py`):
   - the Clients-page control works with identity and CSRF, refuses a missing CSRF token, and `/clients/admin_read`
     is in the CSRF tuple;
   - the approval site's peer and Origin checks apply;
   - `hours` of `0`, `8` and `168` work, while `1`, `9999`, `-8`, `abc` and a missing value are refused; the role is
     refused for disabled or revoked clients;
   - disable, revoke and remove end the role, and so does a restart (the role is not in `clients.json` afterwards);
     enabling a client again after a disable does not bring the role back;
   - moving the wall clock back does not extend the role;
   - the sweeper logs expiry exactly once, and a read after expiry but before the sweep gives 403 without deleting
     the entry;
   - no `/v1/approver/*` route can set the role;
   - the Clients tab shows the role and its "Admin reads" panel, which holds at most 50 entries.
8. **Audit** (`test_admin_audit_events.py`):
   - each read, including the index, writes one `admin_read`;
   - each refusal reason (`off`, `rate`, `method`, `view`, `query`, `not_found`) is logged and coalesced per window,
     and the caller's `/v1/audit` shows it with `reason` only;
   - the caller's `/v1/audit` shows its own reads with only `view` and `rows`, and never shows
     `client_admin_read_set` or `client_admin_read_expired`;
   - the new events are classified, with `clients.py` and `admin_api.py` added to `event_names_in_broker()`.
9. **View edge cases**:
   - `?name=` with an internal secret or an alias gives the same 404 as an unknown name, while a real name gives 200;
   - an ssh credential shows `vars: []`;
   - `tls_pins` is `[]` both for a chain-verified credential and for one with `tls_verify: false`, and the two rows
     are otherwise identical;
   - an active and a revoked client with the same name are both listed;
   - `last_seen` is rounded down to the hour and `created` to the day. With `clients.admin_read_mask_sources: true`,
     IPv4 shows a /24, IPv6 a /64, and an IPv4-mapped IPv6 address a /24 of its IPv4 part; `parse_config` accepts the
     key and rejects a non-boolean;
   - in view 4, several validation `rejected` records (which carry no request id) each count once; `bad_request` records are never
     counted, including one caused by a malformed `ssh_sign` request;
     each validation-table entry is matched by a real exception from the validation code, raised before any policy
     read (a spy on the policy lookup proves the order); a `rejected` reason outside the table is not counted;
     `client_auth_failed` and `client_disabled_denied` carry no client;
   - a request naming an internal secret adds to `unknown_credential` in `by_client` exactly as a nonexistent name
     does, with the backend healthy and unhealthy, in http and session requests; records of any mode other than
     `http`, `env` and `session` are never counted;
   - after a credential in the rollup is renamed (its old name becomes an alias), deleted, or made the summary-key
     internal secret, its `by_credential` rows disappear from the next read;
   - a log larger than one scan pass, and a response over 256 KB, still give valid JSON with `truncated: true`.
10. **Rollup** (`test_admin_rollup.py`): rotation and truncation of the audit log trigger a rebuild; a corrupt or
    unwritable rollup is rebuilt, and view 4 says `available: false` meanwhile; the file is
    mode `0600` and written atomically; `audit=None` gives `available: false`; the rollup never reads the log while
    `_lock` or `_cfg_lock` is held (checked by holding each lock during a refresh).
11. **Limiter** (`test_admin_rate_limit.py`): the 31st call in a window, index calls and refused methods included,
    gives 429 and is audited once.
12. **Facade and snapshot purity** (`test_admin_facade.py`):
    - `admin_api` imports no module that changes state and never receives the `Broker`;
    - for each view, `Broker.admin_snapshot()` makes no backend, vault or `rdns` calls and starts no catalog refresh;
    - with expired requests in `_by_id` and expired enrollments in `ClientStore._pending`, `_by_id`, `_pending`,
      `_cooldown` and the audit log are unchanged after every view, and no `expired` event is written by a read. This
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

1. Bead `agent-secret-broker-89s`: drop `auto_approve_max` and `timed_grants` from `/v1/status`, and consider the
   live proposal count on `/v1/machines`. This is small and separate.
2. Server: `admin_api.py`, the snapshot builder, the rollup, the capability in `ClientStore`, the Clients-page
   control and "Admin reads" panel, `Cache-Control` in the client listener's `_json()`, the audit events and the
   tests. The routes answer 403 for every client until the human turns the role on, so this can ship dark.
3. The Rust CLI, the docs and a CLI version bump (which moves `LATEST_CLIENT_VERSION` through its usual three-way
   pin).
4. Separately: the human-side Health panel and `notify_transport_failed` (bead `agent-secret-broker-ytv`).

## Decisions

Ryan's answers to the open questions of revision 4.4:

1. **Access model:** as proposed. A per-client **Admin read** switch on the Clients page, for 8 hours or 7 days,
   held in memory only.
2. **`last_source`:** shown exactly, not masked.
3. **The boundary:** as proposed. Agents get no delivery, expiry, pending or upstream-failure counts. Those go to the
   human-side Health panel (bead `agent-secret-broker-ytv`), which is a later change.
4. **CLI:** the Rust `asb` only. (Since #182 it is the only client: `client/asb` was removed, so the help text
   lives in `crates/asb-cli/text/help/admin.txt` and needs no "Rust asb only" mark.)

## As built

- **The rollup is in memory, not a file.** `admin_api.Rollup` is fed from `Broker.log` as each event is written (a
  few dict updates under its own small lock, never any I/O) and, once at startup in a background thread, from the
  last 64 MB of the audit log (records older than the process's first sequence number). So there is no rollup file
  to rotate, corrupt, rebuild or protect, and test 10 is replaced by tests of `feed`, `backfill` and `snapshot`
  (completed days only, the `MAX_DAYS` trim, a missing log, a missing directory). View 4 answers
  `available: false` until the startup scan finishes, and when there is no audit log.
- **No CLI version bump.** `LATEST_CLIENT_VERSION` stays at 1.4: bumping it would mark every freshly upgraded 1.4
  client as outdated for a command most of them never need. An older `asb` just says "unknown command admin".
- **The role check comes before the view name**, so without the role an agent cannot probe which views or
  credentials exist (every `/v1/admin/<anything>` is 403); with the role an unknown view is 404.
- **`Cache-Control: no-store`** is on every client-API JSON answer, not only the admin views.
- **View 2 is flat:** `backend_type` (not `backend.type`), `client_list` (the `files.clients` state), and
  `features` as booleans (`http_sessions: true`, not `{"enabled": true}`).
- **Error codes** are `admin_` plus the reason: `admin_off` (not `admin_read_off`), `admin_rate`, `admin_method`,
  `admin_view`, `admin_query`, `admin_not_found`, and `admin_too_large` (500) for a non-series view over 256 KB.
  View 4 truncation drops whole days from all three series together.
- **`admin_read_refused` is coalesced per client and reason for 30 s** (the client store's auth-failure window,
  with a `suppressed` count), not per limiter window.
- **TLS pins** are shown as `sha256:<hex>` (`tlspin.show`), the way `asb fingerprint` prints them.
- `HEAD`, `OPTIONS` and unknown verbs keep the listener's stdlib 501, answered before authentication.
- Bead `agent-secret-broker-89s` (`/v1/status` no longer reports `auto_approve_max` or `timed_grants`) shipped
  separately, in PR #180.

## Review history

**Revision 2**, from the first agy review:
- Corrected facts: PUT, PATCH and DELETE already answer 405; only `ClientStore` has file-state flags; the catalog
  stores no `kind`; `created` is `{"by", "at"}`; `approval` values are `prompt` / `allow`; `_catalog_stats` keys;
  listener state is not tracked; names are not unique; `clients.parse_config` rejects unknown keys; the Python client
  is frozen.
- Removed `created`, `guidance_invalid`, `sent` counts, live subscription and pending state, trust warnings and
  `timed_grants`.
- Dropped the agent-requested card and "until turned off"; made the role memory-only; added the CSRF tuple entry.

**Revision 3**, from the second agy review:
- Added "no number that depends on whether a human was asked" and turned counts into yes/no per day.
- Fixed-class mapping, deny by default, for `rejected` reasons; only TLS pins shown; facts about `backend_error`,
  `notify.build()`, `pending()` side effects, exit codes and History.
- Concrete Rust-only plan (#175 precedent); fixed gate order; `Cache-Control` on every response; rollup robustness.

**Revision 4**, from the third agy review. That review showed that even yes/no per day, upstream classes,
`requested` counts and `could not notify` failures follow the approval decision. The fix is a boundary rather than
more patching:
- **Agent views hold only facts fixed before, or independent of, any approval decision.** Delivery, expiry, queue,
  upstream and release-failure data leave the agent side for a human-side Health panel (a separate bead). The three
  views that were built on them (delivery, audit rates, queue) are replaced by one "input failures" view: validation
  refusals, malformed requests and authentication failures.
- `backend.failing_days` uses only catalog and warm-up errors. (Revision 3 also assumed `release failed: vault`
  classifies as `vault`, but `error_class` gives `release_failed`.)
- Records without a request id are counted per record; the validation table is tested to fire before policy.
- ssh credentials show `vars: []`, as `available()` does.
- Gate order: authentication and the limiter now come before the method check, so a refused write can be
  attributed and charged. `close_connection` is set before authentication for any non-GET, and `_authed()` never
  reads the body.
- The boundary test: the same traffic, with denials, expiries, `ws_allow`, exec read-only rules and broken
  transports, must give byte-identical views across policy pairs, with a positive control.
- Noted a small existing signal: `/v1/machines` returns the live count of staged proposals.

**Revision 4, second round**, from the fourth agy review (which called the boundary sound, pending these fixes):
- `backend.failing_days` removed: `backend_error` and `catalog_error` are triggered by requests, sessions, plans and
  the human's edits, so they depend on approval. They go to the Health panel.
- View 4: an internal secret counts as `unknown_credential` exactly like a nonexistent name (dropping it would have
  been an existence oracle); exec and sudo records are excluded (their per-client allowlists run first);
  `by_credential` is filtered against the live catalog at read time; `bad mode` and 413 are gone from the table
  because they are never audited.
- `listeners` removed (the approval port is a protected own port). Role expiry uses the monotonic clock.
  `GET /v1/admin` validates its query before answering `enabled: false`.
- Tests for each of these, and for enable-after-disable.

**Revision 4, third round**, from the fifth agy check:
- View 2 no longer repeats `backend.ok` or the catalog stats: request- and session-started refreshes set them. They
  stay on `/v1/status` as today.
- View 4 also excludes `plan` records, maps both texts of "unknown secret name" to one class, and no longer lists
  internal-secret refusals as dropped (they count as unknown names, as round two decided).

**Revision 4, fourth round**, from the sixth agy check:
- View 4 counts only `http`, `env` and `session` records instead of excluding modes one at a time (`ssh_sign` was the
  next case: its `ssh_agent: "off"` check runs before validation).
- "Unknown secret name" is matched by prefix, which covers the third wording, used by sessions.
- `bad_request` is no longer counted: it is logged after `create()` has run its policy checks, and it has no mode
  (seventh agy check).
