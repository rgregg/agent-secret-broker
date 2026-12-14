# Approval options: once, this request for N minutes, up to this risk, anything

Status: **design, for review**. Nothing here is implemented yet. Written against `main` at c677d4e (the deployed
version). Open questions for Ryan are collected in [section 9](#9-open-questions-for-ryan).

## 1. The ask, and why

When a request reaches a human, the card should offer four choices:

| # | Option | In one line |
|---|---|---|
| 1 | **Once** | Approve this request. Nothing is remembered. |
| 2 | **This request, N min** | Approve this request, and the *same* request again, for 5 / 15 / 30 / 60 minutes. |
| 3 | **Up to this risk, N min** | Approve any request for this credential rated at or below this one's rating, for N minutes. |
| 4 | **Anything, N min** | Approve any request for this credential, for N minutes. |

They should work the same way in every request mode: `http`, HTTP sessions, WebSocket sessions, `env`, `exec`,
`ssh_sign`, and requests that name several credentials.

**What the last 14 days showed (Dec 1-14).** About 5,900 requests, 557 reached Ryan's phone. The main causes:

- **exec grants are pinned too tightly.** A timed grant made on a remote command is pinned to key + host + port +
  account *and* capped at the rating of the command it was made on (`Broker._exec_grant_ceiling`). A 30-minute
  grant given on a low `ls` does not cover the next medium script on the same server: it prompts again and is
  audited `grant_skipped` (`reason: risk`). `timed_grants.max_risk` can only lower this ceiling, never lift it. In
  Ryan's words: "I just want to say you're allowed to do whatever you want with that server + credential for the
  next 30 minutes, but I can't do that."
- **Always is missing where it is needed.** It is not offered for `exec`, `ssh_sign`, requests naming several
  credentials, or env commands whose script text the broker cannot read (`always_allow_eligibility`,
  `scripts.script_not_visible`): `sh -c '... "$VAR"'` with a nested script, bare venv commands, nested
  `asb X -- ...`. Timed grants are refused for the last group too.
- **An Always made at a lower rating does not cover a later, higher-rated request.** That is correct for a
  no-expiry approval, but there is no short-lived way to say "the next half hour, whatever it is".
- **Sessions** already have Always (a stored session rule). The prompts that remain there are manifests slightly
  outside the stored rule (a `PUT` added, one more host).

Options 2-4 fix all four with one time-boxed mechanism. Always, rules, SSH host rules and plans stay as they are.

### What exists today, in these terms

Today's "Approve for N min" chips are already close to option 4 for `http`, `env` and `ssh_sign` (no risk ceiling,
any request for the exact credential set in that mode). The differences: an `http` grant made from a GET covers
only reads; an `env` grant never covers a hidden script; and an `exec` grant is effectively option 3 pinned to the
server. Option 2 does not exist anywhere. Option 3 exists only for `exec`, and only by accident of the ceiling rule.

## 2. The model: one grant record

Options 2, 3 and 4 create a **grant**. A grant is time-boxed, kept by the broker (not the vault) and never longer
than 60 minutes. Option 1 creates nothing.

```json
{"id": "9f2c41aa",
 "kind": "exact" | "ceiling" | "any",
 "secrets": ["agent-ssh"],            // the exact credential set, sorted
 "mode": "exec",                      // the mode family it covers (table below)
 "client": "c-1a2b3c4d",              // or "*" when the approver chose any client
 "target": ["nas.lan", 22, "ryan"],   // exec and ssh_sign: what it is pinned to (else absent)
 "match": "sha256:…",                 // kind exact: the request fingerprint (else absent)
 "bounds": {…},                       // kind exact, session modes: the manifest bounds (else absent)
 "max_risk": "medium",                // kind ceiling: the ceiling (else absent)
 "minutes": 30, "created_at": 1765700000.0, "expires_at": 1765701800.0,
 "created_by": "ryan", "channel": "link", "request_id": "r-…"}
```

A grant covers a later request when **all** of these hold:

1. The request's credential set **equals** `secrets` (a subset or superset does not match, as today).
2. Its mode is in the grant's mode family (no grant crosses families; see section 3).
3. Its client is `client`, or `client` is `*` and the requester is an enrolled client (never the legacy shared key;
   see section 7).
4. For `exec` and `ssh_sign`: the request's verified target equals `target`.
5. Per kind:
   - `exact`: the request's fingerprint equals `match` (session modes: its manifest lies inside `bounds`).
   - `ceiling`: the request's rating is at or below `max_risk`. A missing verdict counts as **high**.
   - `any`: nothing more.
6. The safeguards in section 5 (script visibility, host-key state) allow it.
7. The deadline has not passed and the grant has not been revoked.

Checked under the decision lock as today (`Broker._standing_claim`), so a human decision and a grant never both act.

## 3. How the options map onto each mode

### 3.1 Mode families

| Family | Request modes it covers | Why separate |
|---|---|---|
| `http` | `http` (single calls) | the credential goes into a header the broker sends; the agent sees only the response |
| `env` | `env` | the plaintext value is released to the requesting machine |
| `exec` | `exec` | a command runs on a server as an account |
| `ssh_sign` | `ssh_sign` | a login signature: what the session does next is invisible |
| `http_session` | `session` (kind http) | opens a window of calls |
| `ws_session` | `session` (kind ws) | opens a WebSocket the broker holds |
| `ws_message` | `ws_message` (a held frame) | sends one frame of a type the credential's allow list lacks |

Ryan's option 4 says "any request for this credential". This design reads that as "any request **in this mode
family**". A grant made on an `http` call that also released the plaintext value through `env`, or opened an SSH
login from a key whose card showed a remote command, would hand over far more than the card showed. This is open
question Q1.

### 3.2 "This specific request" (option 2), per mode

The fingerprint is a SHA-256 over a canonical JSON object built by one function (`approvalopts.fingerprint(mode,
spec)`), computed from what the broker itself parsed and showed, never from client-supplied hashes.

| Mode | Fingerprint covers | Not part of it (may differ) |
|---|---|---|
| `http` | method; scheme, host, port, raw path and raw query; SHA-256 of the body **as templated** (`{{VAR}}` unfilled); sorted header names and templated values; `store_as` is never eligible | the filled secret values; the response options (`-o`, output format) |
| `env` | `argv` exactly; `cwd`; the sorted, **verified** script SHA-256s (`scripts.hash_verified`); the credential set | environment variables other than the injected ones; timing |
| `exec` | host, port, account; for a command the exact text the broker will send (the rebuilt argv for a simple command, byte for byte otherwise); for a script its SHA-256 and interpreter | `timeout_s` |
| `ssh_sign` | the **verified** host key fingerprint and the account inside the signed login data (exactly what an SSH host rule matches) | the session nonce (different every login) |
| `session` (http) | not a hash: `bounds` = the card's hosts, methods and final TTL/call limits; a later manifest matches when its hosts and methods are subsets and its limits are no larger (`sessionrules.within`, as session Always does) | the purpose text |
| `session` (ws) | `bounds` = scheme, host, port, path (as prefix), query flag, final TTL/frames, as session Always does | purpose |
| `ws_message` | message type and SHA-256 of the frame (what `_ws_message_send` already checks) | which open session it is on (same credential and client) |

Option 2 is offered for `ssh_sign` only when the login has a verified host identity (a valid single-hop
session-bind chain). SSHSIG (commit signing) and plain `publickey` logins have no target to fingerprint: they get
option 1 and option 4 only.

### 3.3 What options 3 and 4 bind to, besides the credential

- **The requesting client, always by default.** The existing "only this client / any client" toggle stays
  (`rule_scope`), defaulting to this client. Recommendation: for option 4, offer only "this client" (open
  question Q4).
- **The mode family** (above).
- **exec and ssh_sign: the server and account.** Recommended, and matches what Ryan said ("this server +
  credential"):

  | | Pinned to host + port + account (recommended) | Whole key, any pinned host |
  |---|---|---|
  | What a grant means | a shell on *that* box as *that* user for N min | a shell on every box the key reaches |
  | Fixes the audit pain | yes: the prompts were repeated work on one server | yes |
  | Blast radius of a compromised agent | one server | every server in `ssh_hosts.allowed_hosts` |
  | Prompts when work spans two servers | one per server (a chip each) | one |
  | Matches today | yes (exec grants are already pinned) | no |

  For `ssh_sign`, option 4 is the exception: today a timed grant covers any signature by the key. Keep that for
  option 4 when the request had **no** verified host (there is nothing to pin), and pin to the verified host when
  it had one. Q3 asks whether Ryan also wants an explicit "any server for this key" choice.
- **exec: an unpinned or changed host key is never covered**, and its card offers no grant (unchanged).

### 3.4 Which options each mode offers

| Mode | 1 Once | 2 This request | 3 Up to this risk | 4 Anything | Always |
|---|---|---|---|---|---|
| `http` | yes | yes | yes | yes | yes (unchanged) |
| `http` with `--store-as` | yes | no | no | no | no |
| `env` | yes | yes (incl. a hidden script, see 5.1) | yes, visible scripts only | yes (see 5.1) | yes (unchanged) |
| `exec` (pinned host) | yes | yes | yes | yes | no (rules are the lasting form) |
| `exec` (unpinned / changed host) | once / remember / replace, as today | no | no | no | no |
| `ssh_sign` | yes | verified host only | no (every signature is high) | yes | no (SSH host rules) |
| `ssh_sign`, key set to `ask` | yes | no | no | no | no |
| `session` http / ws | yes | yes | no (high by code) | yes | yes (session rule, unchanged) |
| `ws_message` | yes | yes | no (not rated) | yes | yes (type added to allow list, unchanged) |
| several credentials | yes | yes | yes | yes | no |
| `store`, `sudo`, `credential`, `guidance`, `rules`, `plan` | as today | no | no | no | no |
| internal credential (summary key) | yes | no | no | no | no |

When the request is rated **high** (or has no verdict), option 3 is the same as option 4 for every mode except a
hidden env script, so the card hides option 3 and shows option 4's wording. That keeps the picker to the choices
that differ.

**Several credentials.** All three grant kinds bind to the exact set, as today's timed grants do. Always stays
single-credential (a pair needs an `auto_approve` rule listing both).

**Option 4 for sessions** means: any session-open manifest for this credential that the credential itself allows
(its allowed hosts and ports, the destination guard, the per-client session caps), with limits no larger than the
configured `sessions.max_ttl_s` / `max_calls`, is opened without asking for N minutes. Sessions already open keep
their own absolute deadline; a grant never extends one. This is what removes the "manifest with PUT added"
prompts without a wider stored rule.

## 4. Fit with what exists, and what it replaces

| Today | After |
|---|---|
| Timed grants (`grants.json`, `GrantStore`): exact set + mode, `read`/`any` scope, no ceiling | **Replaced** by grants of kind `any` (option 4). The `read` scope goes away for new grants: option 3 (rating ceiling) is the narrower choice. Same file, new key. |
| exec timed grants (`exec_grants`, `_exec_grant_ceiling`) | **Replaced**: the old behaviour is option 3 with `target`. Option 4 adds what Ryan asked for. `_exec_grant_ceiling` is deleted. |
| `timed_grants` config (`enabled`, `durations`, `max_minutes`, `max_risk`) | **Kept, renamed in docs to "approval options"**, key name unchanged for compatibility. `durations` default becomes `[5, 15, 30, 60]`. `max_minutes` hard limit becomes 60 (was 1440). `max_risk` keeps its meaning as an operator cap on every grant kind (default `high` = no cap; a request rated above it is never covered by any grant). New: `kinds` (default `["exact", "ceiling", "any"]`) so an operator can switch a kind off. |
| Always (`standing` in vault metadata) | **Kept unchanged**: no expiry, http/env, single credential, records `max_risk` when chosen above `auto_approve_max`. It is the "forever, for this kind of request" choice; grants are the "for the next half hour" choice. |
| `risk.auto_approve_max` | **Unchanged**: still caps `approval: allow` and Always (unless an Always recorded a higher `max_risk`). Grants never read it. |
| `auto_approve` rules (config and Policies page) | **Unchanged**, and checked before grants. |
| Session rules / session Always | **Unchanged**. Option 2 and 4 on a session card create a grant, not a stored rule (no vault write, gone in an hour). |
| SSH host rules (`ssh_rules`) | **Unchanged** (days or forever, per verified host + account). Option 2 on an SSH card is the same match for N minutes. |
| Plans | **Unchanged**: an exact, use-counted manifest for unattended work is a different thing. A grant never covers a `--plan` call (it is matched by the plan) and a plan never creates a grant. |
| `approval: allow` (legacy) | Unchanged. |

### Evaluation order (after the assessment)

1. Refusals that happen before a request exists (allowed hosts, destination guard, `ssh_hosts`), unchanged.
2. Never-auto client, `ask` key, `--store-as`: a human, whatever any grant says (unchanged).
3. SSH host rule, then `auto_approve` rule (unchanged).
4. `approval: allow` with `auto_approve_max` (unchanged).
5. Always (unchanged).
6. **Grants**, narrowest kind first: `exact`, then `ceiling`, then `any`; this client's before any-client. The
   first that covers wins. Each one found that does not cover is audited `grant_skipped` with a reason, as today.
7. Otherwise the human is asked.

### Storage and migration

- Grants stay in `grants.json` beside the audit log (atomic write, mode 0600, no values, no tokens). The new broker
  writes them under a new key, `approval_grants` (format version 6). A broker from before this ignores that key,
  so a **downgrade drops the new grants instead of widening them** (the same trick `exec_grants` and
  `client_grants` use).
- **Existing grants** are at most 60 minutes old under the default config. On load the new broker reads
  `grants`, `client_grants` and `exec_grants` and converts each, never wider than it was:
  - `http` `any`, `env`, `ssh_sign`, legacy (no mode) → kind `any` in its mode (legacy keeps covering `http` and
    `ssh_sign` only, as today).
  - `http` `read` → kept as a kind-`any` grant with `methods: ["GET", "HEAD", "OPTIONS"]`. This is the only place
    a method filter survives, and it disappears when those grants expire.
  - `exec` → kind `ceiling` with its `target` and `max_risk`.

  It then writes only `approval_grants`. A grant whose deadline is further out than the new 60-minute cap is
  clipped to `created_at + 60 min` (audited `grant_dropped` if that is already past).
- Always approvals, stored rules and SSH host rules are not touched.

## 5. Safeguards and risk ratings

### 5.1 "Script not visible" (env)

`scripts.script_not_visible` is true when an env command's script text is unreadable, from stdin, cut off, or the
broker does not positively understand `argv` (nested `asb`, `sh -c` calling a file it has no entry for, a venv
binary it cannot classify). Today such a request is never covered by a grant or Always, and no grant can be made
from it. Proposed:

| Option | Hidden script | Reasoning |
|---|---|---|
| 2 (exact) | **covered**, when no code comes from stdin (`-` operand, `bash < x`) and every script entry that *was* sent hashes as before | The human approved this exact `argv` without seeing the script once; repeating that exact `argv` for N minutes is the same decision. What can change is the file's contents, which the human also could not see the first time. |
| 3 (ceiling) | **not covered**, and still not creatable from one | The ceiling is only as good as the rating, and a rating of a script nobody can read is a guess. |
| 4 (anything) | **covered**, and creatable from one | The human said "anything". The card says so: "including commands whose script the broker cannot read". |
| Always | not covered (unchanged) | Forever, and on a rating that cannot see the script. |

The client-side sha256 re-check before running (exit 6) and the interpreter environment scrubbing stay as they are.

### 5.2 Ratings

- A missing or invalid verdict counts as **high**, for the ceiling check and for choosing what the card offers.
- Option 3's ceiling is **the current request's rating**, fixed when the grant is made. A request rated later by a
  late rating (`rating_late`) is checked against the rating it had when the claim ran, as today.
- The rating used for a later request is whatever the classifier says then. A request rated above the ceiling is
  audited `grant_skipped` (`reason: risk`, `risk_level`, `max_risk`) and asks.
- Option 2 and option 4 do not read the rating (the fingerprint, or the human's "anything", is the gate), except
  that `timed_grants.max_risk`, if an operator lowered it, caps every kind.

### 5.3 Host keys (exec, ssh_sign)

Unchanged: a command on a host whose check is unfinished, failed, unpinned or changed is never covered and its
card offers no grant. An ssh_sign grant pinned to a host is matched on the verified host key, never on a name the
client claimed.

## 6. Channels and UI

### 6.1 Who can create which option

| Channel | 1 | 2 | 3 | 4 | Notes |
|---|---|---|---|---|---|
| Dashboard card | yes | yes | yes | yes | today's `may_create_grant` |
| Approval-link page `/a/<nonce>` (and the iOS home-screen app, which is this page) | yes | yes | yes | yes | |
| ASB Approver app, request row (macOS, Linux) | yes | yes | yes | yes | |
| ASB Approver app, banner action | yes | **proposed: yes, one fixed duration** | no | no | see below |
| Web push, Home Assistant, Telegram buttons | yes | no | no | no | unchanged |

There is no native iOS or Android app; the iOS "app" is the approval site saved to the home screen and gets the
link page's UI.

**Notification buttons.** Push, Home Assistant and Telegram stay Approve / Deny. Their token proves someone could
press a button on a lock screen or in HA, not that a person read the card; a widening choice made there would be
made blind.

The **approver app's banner** is different: it is signed in with OIDC as the one allowed user, and the banner
shows the same summary as the row. Proposal: the banner may offer **one** extra action, "Approve, repeat 15 min"
(option 2 at a duration set by `approver_api.actions.repeat_minutes`, default off). Option 2 is the only choice
that approves nothing the banner did not show. Options 3 and 4 need the full card. Q6 asks whether Ryan wants this.

### 6.2 The card (dashboard and link page)

One compact block under the request, replacing today's "Automatically approve..." chip row:

```
 ┌──────────────────────────────────────────────────────────┐
 │ [ Approve ]  [ Deny ]                                     │
 │                                                           │
 │ Keep approving for   (5) (15) (30) (60) min               │
 │   ● this exact request                                    │
 │   ○ agent-ssh on ryan@nas, rated medium or lower          │
 │   ○ anything with agent-ssh on ryan@nas                   │
 │   for: this client ▾                        [ Always… ]   │
 └──────────────────────────────────────────────────────────┘
```

- **Approve** is option 1. A duration chip approves *and* creates the grant of the selected kind. Nothing is
  selected by accident: the kind defaults to option 2 (the narrowest) on every card.
- Each kind's line names what it covers in plain words, built by one function (the `covers_label` successor) so
  the card, the Policies page and the app say the same thing: the credential, `on account@host` for exec, the
  ceiling for option 3, and for env "releases the value to this machine".
- Option 3 is hidden when the rating is high or missing (it would equal option 4). Option 4 on a high request, and
  option 4 on exec, ask for a second tap (the same confirm pattern as Always on a high request): "Approve anything
  with agent-ssh on ryan@nas for 30 minutes? The agent can run any command as ryan there, and what it changes
  stays after the grant ends."
- A kind that is not offered is not shown; when no kind is offered, the block shows one line saying why (as the
  disabled Always chip does today).
- Form values: `approve_grant_<minutes>` (unchanged) plus `grant_kind=exact|ceiling|any`. A missing
  `grant_kind` means `exact`, so a page cached from before this change can never create a wider grant than the
  human picked.
- Phone width: the three kind lines stack; the chips stay on one row; no horizontal scroll.

### 6.3 ASB Approver apps

- **API.** `offered_actions` gains `grant:<kind>:<minutes>` ids at a new `api` level 3, and `/decide` takes
  `grant_kind` beside `grant_minutes`. Each pending request carries `grant_labels: {kind: text}` (the covers line)
  and `grant_confirm: {kind: text}` where a second tap is needed, so the apps never compose policy wording.
- **Old apps (api 1-2)** keep getting `grant:<minutes>`, which the broker maps to **option 3** (ceiling = this
  rating) for every mode: never wider than what the old chip meant for exec, and narrower than today's http/env
  chips. Old apps never see option 4.
- **macOS** (`RequestRow.swift`): a segmented control (This request / Up to medium / Anything) above the existing
  duration buttons; the selected kind's label below it; confirmation sheet reuses the Always confirm view.
- **Linux** (`crates/asb-approver/src/window.rs`, models in `asb-approver-core`): the same three radio rows and
  duration buttons; `Decision::Grant(minutes)` becomes `Decision::Grant { kind, minutes }`, with the action-id
  parser and its tests extended.

## 7. Audit, revocation, caps and threat model

### 7.1 Audit (all hidden from the agent audit API, as today)

| Event | Change |
|---|---|
| `decided` / `approved` | `grant_minutes` plus new `grant_kind` |
| `grant_created` | `kind: timed` stays; new `grant_kind`, `grant_match` (first 12 hex of the fingerprint, exact), `grant_target`, `grant_max_risk`, `rule_client`, `grant_covers_hidden_scripts` (env option 4) |
| `grant_used` | new `grant_kind` |
| `grant_skipped` | new reasons: `fingerprint` (exact grant, other request), `target`, `bounds` (session); `risk`, `script_not_visible`, `method` (migrated read grants) remain |
| `grant_refused` | new reasons: `kind_disabled`, `kind_not_offered` |
| `grant_revoked`, `grant_expired` | new `grant_kind` |

History wording: "standing approval (30 min, this exact request)", "(30 min, up to medium)", "(30 min, anything)".

### 7.2 Revocation

- A credential's **Policies** page lists its grants (kind, covers line, client, time left, Revoke), as today.
- The **Policies** tab lists grants for credential sets and missing credentials, as today.
- The **Clients** tab gains a "Grants" column per client with **Revoke all grants** for that client
  (`GrantStore.revoke_client` already exists). Revoking a client revokes its grants (unchanged).
- New: **Revoke all grants** on the Policies tab, one button, for "something looks wrong".
- The app gets no revoke UI in this change (Q7).

### 7.3 Caps

- Duration: 5, 15, 30, 60 minutes; **60 is the hard maximum** for every kind. Absolute deadline, never extended
  by use; choosing again replaces (and restarts) the same grant.
- Same key → replace: a grant is keyed by (set, mode, client, kind, target, match). A wider grant does not
  remove a narrower one; lookup tries narrowest first.
- At most 20 active grants per credential set and 50 per client; over the cap the request is still approved and
  `grant_refused` (`reason: cap`) is audited.
- Never for the legacy shared key: options 2-4 are not offered to it (it cannot be told apart from another
  machine holding the same key), and an any-client grant never matches it.

### 7.4 Threat model: what a compromised agent on that client can do inside a grant

The attacker is the agent (or anything running as it) on the requesting client, inside the grant's window.

| Grant | It can | It cannot |
|---|---|---|
| Option 2, http | repeat that exact call (same method, URL, body) as often as it likes: a non-idempotent call (send a message, create a record) can be **replayed** | change the URL, method, body or headers by one byte |
| Option 2, env | rerun that exact `argv` in that `cwd`; with a hidden script, **run whatever that file holds now** | run another command; with a visible script, run edited text (the hash moves) |
| Option 2, exec | rerun that exact command or script on that host as that account | anything else on that host |
| Option 2, ssh_sign | log in to that verified host as that account again, and do anything in the session | another host or account |
| Option 3 | anything in that mode family the classifier rates at or below the ceiling. The classifier reads text the agent writes, so a determined agent can try to get a destructive call rated low. The ceiling is as strong as the classifier. | anything rated higher, or not rated (no verdict = high); hidden env scripts |
| Option 4, http | any call the credential's allowed hosts and the destination guard permit, any method | other hosts, other credentials |
| Option 4, env | run anything with the value in its environment; the value is in plaintext on the machine anyway once one env request was released | get another credential |
| Option 4, exec | **a shell as that account on that server** for N minutes, including persistence (an `authorized_keys` line, a cron job) **that outlives the grant** | another server, port, account or key; a host whose key changed |
| Option 4, ssh_sign (pinned) | log in to that host as that account any number of times | another host or account |
| Option 4, ssh_sign (no verified host) | get signatures by that key for anything, as today's timed grant does | another key |
| Option 4, sessions | open sessions within the credential's own limits | exceed `sessions.max_*`, the per-client caps, or the credential's hosts |

**Why option 4 is still bounded.** It is one credential set, one mode family, one enrolled client (the client
secret is per machine), at most 60 minutes, never for the legacy key, never across a pinned host for exec or
verified ssh, never for an internal credential, store, sudo, credential requests, guidance, rules or plans, never
for a client set to never auto-approve or a key set to `ask`, every use audited with the grant id, and revocable
from the Policies and Clients tabs. Everything refused before a request exists (allowed hosts, destination guard,
`ssh_hosts`) still refuses.

**What option 4 does not protect against**, and the card must say: anything the agent does in the window can
have effects that last (exec persistence, data sent elsewhere through an http credential, a value copied out of an
env run). Revoking stops new requests, not what already happened.

## 8. Implementation plan

Each step is a separate PR with its tests; the broker keeps working between them.

0. **Measure first.** A script in `tools/` that replays an audit log through the new matcher and reports, for the
   557 prompts of Dec 1-14, how many each option would have covered had Ryan chosen it on the first request of a
   burst (same credential, client, target, within 30 min). This checks the design against the real pain before
   any UI work, and sets the defaults (which kind is pre-selected, whether 60 is needed).
1. **Fingerprints.** `secret_broker/approvalopts.py`: `fingerprint(mode, spec)`, `bounds(mode, spec)`,
   `offered_kinds(broker, req)` and `covers_label(...)`. Tests: one byte of URL, body, header value, argv, cwd,
   script, command, host, account, port changes the fingerprint; templated values do not; ssh fingerprint needs a
   verified bind; property test that the function is deterministic across dict order.
2. **Store.** `GrantStore` grows `kind`, `match`, `bounds`, `max_risk` for every mode, the `approval_grants` key,
   format 6, migration from `grants` / `client_grants` / `exec_grants`, the 60-minute clip, caps. Tests: each
   migration case never widens; downgrade (an old broker reading the new file) loads nothing; corrupt entry
   skipped; cap refusal.
3. **Claim.** `_standing_claim` / `_standing_find` try exact, ceiling, any; the script-visibility table of 5.1;
   `timed_grants.max_risk` cap; new `grant_skipped` reasons. Delete `_exec_grant_ceiling`. Tests per mode and kind
   from section 3.4, including: exec option 4 covers a high script on the pinned host and nothing on another host;
   option 3 at medium skips a high request and a no-verdict request; hidden env script covered by 2 and 4, not 3;
   stdin script never covered by 2; legacy key never covered; any-client grant prefers this client's.
4. **Create.** `decide_via` takes `grant_kind`; `grant_eligibility` becomes `grant_kinds(req)`; per-mode refusals
   (400, nothing claimed) for a kind not offered; sessions and ws_message accept grants. Tests: every channel ×
   kind × mode against the table in 6.1 and 3.4; token channels refused; app banner only `exact` at the configured
   duration.
5. **Sessions and ws_message.** Session-open claim through `sessionrules.within` against grant bounds and, for
   option 4, the credential's own limits; ws_message exact and any. Tests: PUT added outside an exact grant asks;
   inside an any grant opens with limits capped; open sessions keep their deadline when the grant expires.
6. **Dashboard and link page.** The card block of 6.2, confirm step, phone layout, Policies and Clients tabs
   (columns, revoke all). Tests: rendered card offers exactly `offered_kinds`; form posts round-trip; escaping of
   labels; revoke endpoints CSRF/SSO guarded.
7. **Approver API level 3.** `grant:<kind>:<minutes>`, `grant_labels`, `grant_confirm`; level 1-2 mapping to
   option 3. Tests in `test_approver_api.py`, plus the fixture JSON the apps' tests read.
8. **Linux app**, then **macOS app.** Model, parser and row UI; unit tests for the action ids and the decide body.
9. **Docs.** `reference.md` (Standing approvals, Remote commands Approval, Decision channels, Approver app API),
   `risk.md` (ceiling), `cli.md` nothing (agents see no change), and a TLA+ note if the claim ordering changes the
   `tla/` model.

## 9. Open questions for Ryan

1. **Q1. Does "any request for this credential" cross modes?** Recommendation: no, one mode family per grant (a
   grant made on an `http` call does not release the value through `env` or run a command). If yes, it should be
   a separate, louder choice.
2. **Q2. Option 4 on env covers scripts the broker cannot read.** Recommendation: yes (it is what "anything"
   means, and it is the main env prompt source in the audit), with the card saying so. Option 3 still does not.
3. **Q3. exec / ssh: pin to the server + account?** Recommendation: yes, as you described. Do you also want an
   explicit "any server this key reaches" choice for option 4? It would be the agent-signing problem for N
   minutes.
4. **Q4. Option 4 for "any client"?** Recommendation: options 3 and 4 only for this client; the any-client toggle
   stays for option 2.
5. **Q5. Is 60 minutes enough?** It is the hard cap here (today `max_minutes` can be raised to 24 h). Longer runs
   would use plans or rules.
6. **Q6. App banner action.** Offer one "Approve, repeat 15 min" (option 2) button on the macOS/Linux banner?
   Recommendation: yes, off by default, configured per approver. Push / HA / Telegram stay Approve / Deny.
7. **Q7. Revoke from the app?** Not in this change; Policies and Clients tabs only. Worth adding a "grants active"
   list to the app's menu later?
8. **Q8. Default selection on the card.** Recommendation: option 2 pre-selected on every card. Alternative: remember
   your last choice per credential (convenient, but makes a wide choice sticky).
9. **Q9. Option 2 replay of non-idempotent calls.** Add a use cap (e.g. 100 uses) to option 2 grants, or leave
   them bounded by time only?
10. **Q10. Retire `read` scope.** Today a grant made from a GET covers only reads. This design drops that for new
    grants in favour of option 3. Keep a "reads only" option for http instead?
