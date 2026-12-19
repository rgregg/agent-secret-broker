# Approval options: once, this request for N minutes, up to this risk, anything

> **Update, 2026-12-18:** the shared client key (`client_key_file`, `legacy_client_key`, the `legacy` pseudo-client) has since been removed; every request comes from an enrolled client. What this document says about the legacy shared key is history. See "The removed shared key" in docs/reference.md.

(plus server names for SSH and remote commands, and unreachable remote hosts)

Status: **decided** (Ryan, 2026-12-14; see [section 11](#11-decisions)); being implemented in the order of section 10. Written against `main` at c677d4e (the deployed
version). Sections 8 and 9 cover two related changes Ryan asked for: server names for `ssh_sign` and `exec`, and how
an `exec` request for a server the broker cannot reach is answered. Ryan's decisions on the open
questions are in [section 11](#11-decisions).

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

### Measured: what each option would have saved (step 0)

`tools/replay_approval_options.py` replayed the broker's audit log for Dec 1-14 (run on the broker host, counts
only). 572 requests reached a human. The table assumes the approver picked the same option on every approved
prompt that had no grant yet, and counts how many later prompts that grant would have covered (same client, same
credential set, inside the deadline). It is an estimate from what the log keeps: option 2 compares http method and
URL only (the log has no body), and exec targets by host name.

| Option | 5 min | 15 min | 30 min | 60 min |
|---|---|---|---|---|
| 1 once (today, no chip) | 572 | 572 | 572 | 572 |
| 2 this exact request | 520 | 508 | 494 | 489 |
| 3 up to this rating | 460 | 436 | 417 | 406 |
| 4 anything (all kinds of use, decided) | 403 | 366 | **340** | 322 |

Option 4 at 30 minutes would have removed 232 of the 572 prompts (41%): 85 remote commands, 63 run-with-secret,
44 web calls, 33 session opens, 7 ssh logins. Option 3 alone removes 155, mostly exec (65) and env (57). Option 2 is
modest (78) but is the safe default. What remains is mostly the first prompt of each burst, denials, and the modes
no grant covers (stores, credential requests, proposals, unpinned hosts).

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
 "mode": "exec",                      // kinds exact/ceiling: the mode family; kind any: "*" (every family, section 3.1)
 "client": "c-1a2b3c4d",              // or "*" when the approver chose any client
 "target": ["SHA256:Xk9…", "ryan"],   // exec and ssh_sign: verified host key + account (else absent; section 8.6)
 "match": "sha256:…",                 // kind exact: the request fingerprint (else absent)
 "bounds": {…},                       // kind exact, session modes: the manifest bounds (else absent)
 "max_risk": "medium",                // kind ceiling: the ceiling (else absent)
 "minutes": 30, "created_at": 1765700000.0, "expires_at": 1765701800.0,
 "created_by": "ryan", "channel": "link", "request_id": "r-…"}
```

A grant covers a later request when **all** of these hold:

1. The request's credential set **equals** `secrets` (a subset or superset does not match, as today).
2. Its mode is in the grant's mode family. Kinds `exact` and `ceiling` never cross families; kind `any` covers every
   family for the credential set (section 3.1), still pinned to `target` for `exec` and `ssh_sign`.
3. Its client is `client`, or `client` is `*` (see 7.3 for the legacy shared key).
4. For `exec` and `ssh_sign`: the request's verified host key fingerprint and account equal `target` (never the
   host name; see 8.6).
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

**Option 4 crosses families (decided, Q1).** "Any request for this credential" means every kind of use: a grant
made on an `http` call also covers `env` (which releases the plaintext value to the machine), HTTP and WebSocket
session opens and held WebSocket messages for that credential; one made on an `exec` command also covers `ssh_sign`
logins with that key. Because that is much more than the card's own request, option 4 is the separate, louder
choice: its line on the card lists every kind of use it covers for this credential, it always takes a second tap,
and the confirmation names them ("web calls, run-with-secret (releases the value to this machine), sessions").
It stays bounded by the client (this machine only), the duration (at most 60 minutes), and for `exec` and `ssh_sign`
the pinned server and account: an option 4 grant with a `target` covers `exec` and `ssh_sign` only for that host key
and account. One made on an `ssh_sign` login with no verified host has no target, so it covers `ssh_sign` for any
server and never `exec`. Options 2 and 3 stay within one family.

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

- **The requesting client.** Options 3 and 4 are for this client only (decided, Q4). The "only this client / any
  client" toggle (`rule_scope`) stays for option 2.
- **The mode family** for option 3; every family for option 4 (above).
- **exec and ssh_sign: the server and account.** Recommended, and matches what Ryan said ("this server +
  credential"). "The server" means its verified host key, not the name the request used (section 8.6):

  | | Pinned to host + port + account (recommended) | Whole key, any pinned host |
  |---|---|---|
  | What a grant means | a shell on *that* box as *that* user for N min | a shell on every box the key reaches |
  | Fixes the audit pain | yes: the prompts were repeated work on one server | yes |
  | Blast radius of a compromised agent | one server | every server in `ssh_hosts.allowed_hosts` |
  | Prompts when work spans two servers | one per server (a chip each) | one |
  | Matches today | yes (exec grants are already pinned) | no |

  Decided (Q3): pinned to the host key and account; there is no "any server for this key" choice. For `ssh_sign`
  with **no** verified host there is nothing to pin, so option 4 then covers signatures for any server (as today's
  timed grant does) and never `exec`.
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
  - `http` `read`, or a legacy (no mode) `read` → kept as a web-calls-only kind-`any` grant with
    `methods: ["GET", "HEAD", "OPTIONS"]` (a `read` grant for any other mode covered nothing and is dropped). This
    is the only place a method filter survives, and it disappears when those grants expire.
  - A grant whose `created_at` is in the future, or whose deadline is past the cap from now, is dropped
    (`grant_dropped`).
  - `exec` → kind `ceiling` with its `max_risk`; its (host, port, account) target becomes (pinned host key, account)
    by looking up the key's pinned line for that host and port. A grant whose host is no longer pinned is dropped
    (`grant_dropped`), never widened.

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
 │   ○ anything with agent-ssh on ryan@nas: remote commands  │
 │     and SSH logins (asks you to confirm)                  │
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

**As built (settings, then one action).** The first version above put the kinds in a radio list and option 4
behind its own disclosure with its own chips; on a narrow screen that was too many branches, and it was not clear
which controls were actions and which were settings. The card now has setting rows (outlined chips, labelled): How
long (Once by default, the durations, and each Always the card offers), Covers (timed only), Who (option 2 and
Always), Expires (an SSH host rule); then ONE primary button whose label spells out the result, and a secondary Deny.
Always fits as a How long choice because it is the same act (approve now and keep approving), only without an end;
what it covers is fixed by the broker (the standing scope and the auto-approve ceiling), so Covers hides for it and
its own wording shows instead. Every button's value carries the whole choice (`approve_grant_<kind>_<who>_<minutes>`,
`approve_always_<who>`, `approve_always_script_<who>`, `approve_ssh_rule_<expiry>_<who>`), and per-card CSS shows
only the button for the checked chips, without script. Option 4 is never preselected and its warning shows while it
is picked. The older values stay accepted for cached pages.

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
- The **Clients** tab: a client's rules dialog has **Revoke all N timed approvals for <client>** when it has any.
  Revoking a client revokes its grants (unchanged).
- New: **Revoke all N timed grants** on the Policies tab, one button, for "something looks wrong".
- Both post to `POST /grants/revoke_all` (CSRF and sign-in guarded, optional `client`); each grant is audited
  `grant_revoked` with `revoke_all: true`, then one `grants_revoked_all` (`count`, `rule_client`).
- The app gets no revoke UI in this change (Q7).

### 7.3 Caps

- Duration: 5, 15, 30, 60 minutes; **60 is the hard maximum** for every kind. Absolute deadline, never extended
  by use; choosing again replaces (and restarts) the same grant.
- Same key → replace: a grant is keyed by (set, mode, client, kind, target, match). A wider grant does not
  remove a narrower one; lookup tries narrowest first.
- At most 20 active grants per credential set and 50 per client; over the cap the request is still approved and
  `grant_refused` (`reason: cap`) is audited.
- The legacy shared key: options 2-4 are not offered to it (it cannot be told apart from another machine holding
  the same key: the card says "enroll this machine to keep approving") and no grant matches it, not even an
  any-client one. Its requests are approved once, or by Always and rules, as before.

### 7.4 Threat model: what a compromised agent on that client can do inside a grant

The attacker is the agent (or anything running as it) on the requesting client, inside the grant's window.

| Grant | It can | It cannot |
|---|---|---|
| Option 2, http | repeat that exact call (same method, URL, body) as often as it likes: a non-idempotent call (send a message, create a record) can be **replayed** | change the URL, method, body or headers by one byte |
| Option 2, env | rerun that exact `argv` in that `cwd`; with a hidden script, **run whatever that file holds now** | run another command; with a visible script, run edited text (the hash moves) |
| Option 2, exec | rerun that exact command or script on that host as that account | anything else on that host |
| Option 2, ssh_sign | log in to that verified host as that account again, and do anything in the session | another host or account |
| Option 3 | anything in that mode family the classifier rates at or below the ceiling. The classifier reads text the agent writes, so a determined agent can try to get a destructive call rated low. The ceiling is as strong as the classifier. | anything rated higher, or not rated (no verdict = high); hidden env scripts |
| Option 4, http credential (any family) | any call the credential's allowed hosts and the destination guard permit, any method; **and** get the plaintext value through `env` and run anything with it (even when the grant was made on a web call); open sessions | other hosts, other credentials |
| Option 4, SSH key with a target (exec and ssh_sign) | **a shell as that account on that server** for N minutes, including persistence (an `authorized_keys` line, a cron job) **that outlives the grant** | another server (host key), account or key; a host whose key changed |
| Option 4, ssh_sign (no verified host) | get signatures by that key for anything, as today's timed grant does | another key; `exec` |
| Option 4, sessions | open sessions within the credential's own limits | exceed `sessions.max_*`, the per-client caps, or the credential's hosts |

**Why option 4 is still bounded.** It is one credential set, one client (the client secret is per machine; the
legacy key, see 7.3), at most 60 minutes, never across a pinned host for exec or
verified ssh, never for an internal credential, store, sudo, credential requests, guidance, rules or plans, never
for a client set to never auto-approve or a key set to `ask`, every use audited with the grant id, and revocable
from the Policies and Clients tabs. Everything refused before a request exists (allowed hosts, destination guard,
`ssh_hosts`) still refuses.

**What option 4 does not protect against**, and the card must say: anything the agent does in the window can
have effects that last (exec persistence, data sent elsewhere through an http credential, a value copied out of an
env run). Revoking stops new requests, not what already happened.

## 8. Server names for `ssh_sign` and `exec`

Ryan: "when doing ssh auth, it's super ambiguous which server we're connecting with - we need the client to be able to
provide a suggested name, and the server track the mapping between host key and actual name. If there isn't an existing
mapping, the broker suggests storing the client-provided name/ip and the user can save that information (once verifying
it). For exec we should do the same thing."

### 8.1 What exists today

- **`ssh_hosts.known_hosts`** (per SSH key, in the key's vault metadata) maps host key fingerprints to names. It is
  the only source of a *known* name on an `ssh_sign` card ("Log in to openclaw-linux.lan (192.168.42.127) as 'ryan'").
  It is also authority: `allowed_hosts` names resolve through it, and `exec` pins hosts with it.
- **`ssh_sign` host identity** comes from a verified `session-bind@openssh.com` chain, or from the host key in a
  host-bound login (`publickey-hostbound-v00`). Plain `publickey`, failed binds and SSHSIG have no verified server.
  A forwarded chain carries one fingerprint per hop.
- **`claimed_dest`**: `asb ssh-agent -- <command>` parses the destination from the command line and sends
  `user@host:port` with each sign request. The card labels it "name given by the client, not verified". The
  long-lived agent (`eval "$(asb ssh-agent)"`, the systemd socket) has no command, so it never claims anything.
  That is the common setup, and it is why most SSH cards show only a fingerprint.
- **`exec`**: the request names the host, and the broker connects to it itself. A background probe reads the
  server's host key and sets `host_state` (`pinned`, `new`, `same_key_elsewhere`, `changed`). "Approve and remember"
  writes a `known_hosts` line for *that name and port* (`exec_host_remembered`). A key already pinned under a
  different name "counts for nothing", so `exec` to `192.168.1.5` asks again even when that is the same server as
  `nas.lan`.

So the mapping exists, but only per login key, only from names someone pasted or remembered through `exec`, and with
no way for the long-lived agent to say where ssh is connecting.

### 8.2 The client's suggested name

- **`exec`**: the `HOST` argument is the suggestion (a name or an IP literal, as today). The broker resolves it and
  records the address it actually connected to. Both come from the broker's own connection, so they are verified
  against the host key the probe saw.
- **`ssh_sign` with `asb ssh-agent -- <command>`**: `claimed_dest`, unchanged.
- **`ssh_sign` from the long-lived agent (new)**: OpenSSH 8.5+ runs `KnownHostsCommand` before authenticating, with
  the host name being connected to (`%H`), the port (`%p`) and the presented host key's fingerprint (`%f`). The
  proposal adds `asb ssh-agent hint %H %p %f`, installed in `~/.ssh/config` by `asb ssh-agent --install-config` or
  by hand:

      Host *
          IdentityAgent /run/user/1000/asb-agent.sock
          KnownHostsCommand /home/ryan/.local/bin/asb ssh-agent hint %H %p %f

  The `hint` subcommand prints nothing, so it never changes ssh's own host verification. It tells the running agent
  over its socket: "a connection to `nas.lan:22` was offered host key `SHA256:…`". When a session-bind for that host
  key arrives within a few seconds, the agent attaches `nas.lan:22` to the sign request as `suggested_dest`. The
  suggestion is matched to the **verified** host key, not to "whatever connection came next", so two parallel
  logins cannot swap names. The exact `%`-tokens need confirming against the OpenSSH version in use; an ssh without
  `KnownHostsCommand` just sends no suggestion.
- **No suggestion** (old ssh, SSHSIG, a client that sends nothing): the card shows the fingerprint, as today.

### 8.3 The mapping the broker keeps: a server directory

A broker-wide table, keyed by **host key fingerprint**, holding labels only:

```json
{"SHA256:Xk9…": {"names": ["nas.lan", "nas"], "addresses": ["192.168.1.5"],
                 "key_type": "ssh-ed25519",
                 "confirmed_by": "ryan", "confirmed_at": "2026-12-14T18:00:00Z", "channel": "link",
                 "first_seen": "…", "last_seen": "…", "replaced_by": null}}
```

- **Keyed by host key, not by login key.** A server is the same server whichever SSH key logs in to it. The
  per-key `known_hosts` lists stay as they are: they remain the authority for `allowed_hosts` and `exec` pinning.
- **Names are labels.** The directory decides nothing. No rule, grant, `allowed_hosts` entry, `exec` pin or SSH
  host rule reads it. It only changes what the card, the notification and the history say.
- **Several names and addresses per key** (up to 10 of each). A server reached as `nas.lan`, `nas` and
  `192.168.1.5` is one row. Addresses are tagged with where they came from: `exec` addresses are observed by the
  broker; `ssh_sign` addresses are suggested by the client and confirmed by the human.
- **One name on several keys** is allowed but flagged. It happens after a rekey or behind a load balancer. The
  card says "nas.lan is also saved for SHA256:Ab3… (saved 2026-11-02)".
- **Seeding.** On first start the directory is built from every key's `known_hosts` lines (fingerprint → names,
  marked `source: known_hosts`), so cards that already show names keep showing them.
- **Storage.** A state file, `servers.json`, beside the audit log (atomic write, mode 0600), like `grants.json` and
  `ssh_rules_state.json`. Labels change often, and vault metadata writes are rate limited and tied to one credential
  item. Losing the file loses labels only, never access. The trade-off: a vault rebuild or a new host keeps the
  pins but not the extra labels, unless the file is backed up with the audit log. This is open question Q12.

### 8.4 What the card shows

Name resolution, strongest first:

1. **Pinned names**: names a `known_hosts` line on *this* key gives the verified fingerprint. Shown plainly:
   "Log in to **nas.lan** as ryan".
2. **Saved names**: the directory entry for the verified fingerprint. Shown plainly, with "saved by ryan on 12-14"
   in the technical details.
3. **Suggested name** (`suggested_dest`, `claimed_dest`, or the `exec` HOST with no saved entry): shown in a
   different style as "**nas.lan?** suggested by the client, not verified", with the fingerprint beside it.
4. **Nothing**: "Unknown server SHA256:Xk9… (ssh-ed25519)".

When a verified server has no saved name and the request carries a suggestion, the card adds **"Save this name"**:
"This server's host key is SHA256:Xk9…. Compare it with the server (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
on the server) before saving." Saving takes a tick ("I compared the fingerprint"), happens only on the dashboard,
the link page or an approver app row (never a notification button), works whether the request is approved or
denied, and is audited `server_name_saved`. The approver may edit the name before saving (same character rules:
ASCII letters, digits, `.`, `-`, `:`, or an IP literal; no lookalikes). A later card for that host key shows the
name as known.

**Name/key mismatches**, which matter more than unknown names:

- **The suggestion names a server saved under a different key**: a red banner, the same pattern as an `exec`
  `changed` host. "The client says nas.lan, but nas.lan is saved with host key SHA256:Ab3… and this server presents
  SHA256:Xk9…. This is what a reinstalled server looks like, and also what a man-in-the-middle looks like." Buttons:
  "This is nas.lan now (rekeyed)" (tick required; moves the name, marks the old entry `replaced_by`, audited
  `server_name_replaced` with both fingerprints) or "Leave the saved name". Nothing in this choice changes
  `allowed_hosts`, `exec` pins or rules: a rekeyed server those pin still fails exactly as today until the key's
  Policies page is updated.
- **The verified key has a saved name but the client suggests another**: show the saved name, and in small text
  "client suggested backup.lan". Offer "Also call it backup.lan" (adds a name, same tick).

**Unverified and forwarded connections.** No verified fingerprint means nothing to key on: the suggestion is shown
as unverified and **no save is offered**. A forwarded chain shows the saved name of each hop. A suggestion is
attached only to the final hop, and only if the hint's fingerprint matches that hop.

### 8.5 `exec` naming

- The probe's verified fingerprint is looked up in the directory. When `HOST` is unpinned but the key is pinned for
  this login key under another name, or saved in the directory, the card says "**192.168.1.5** is the same server as
  **nas.lan** (same host key SHA256:Xk9…)" instead of "First time seeing this key". It also offers "Approve and
  remember 192.168.1.5 as another name for nas.lan", which adds the name to the existing pinned line.
- Whether an exact host key match should count as pinned *without* asking is open question Q13. The recommendation
  is to keep asking once per new name: `allowed_hosts` and exec rules are name-based, so a new name is a policy
  change, even though the key proves it is the same machine.
- "Approve and remember" also writes the directory entry (name, the address the broker connected to, the
  fingerprint), so `ssh_sign` cards for that server show the name too.

### 8.6 Grants and rules pin by key, not by name

- **`ssh_sign`** grant targets are the verified fingerprint plus the account (as SSH host rules already are).
- **`exec`** grant targets change from (host name, port, account) to (**pinned host key fingerprint**, account).
  The request must still be on a pinned host (name and port pinned on this key, probe shows that key), and the run
  still connects with exactly that key. A grant made on `nas.lan` therefore also covers `192.168.1.5` once that name
  is pinned to the same key, and covers nothing after a rekey until a human replaces the pin. Section 3.3 and the
  grant record in section 2 use this target.
- `exec` `auto_approve` rules stay name-based (`host`, `port`), as today. Moving them to fingerprints is out of scope.
- The directory is never consulted for any of these.

### 8.7 Threat model for names

| Attack | Result |
|---|---|
| The client suggests a trusted name (`nas.lan`) for an unknown server | The card shows "nas.lan? suggested by the client, not verified" in the unverified style, with the fingerprint. An unknown fingerprint is never shown as known, whatever the suggestion. |
| The client suggests a name already saved for another key | The red mismatch banner (8.4). |
| The human saves a wrong name without comparing the fingerprint | Later cards show a wrong *label*. Nothing grants on it: rules, grants, pins and `allowed_hosts` match fingerprints or pinned lines. The tick and the fingerprint on the card are the safeguard; the label is still marked "saved by you" in the technical details. |
| The hint is replayed or raced (`KnownHostsCommand` for one host, a login to another) | The suggestion is attached only to a bind whose verified fingerprint equals the hint's fingerprint, so it cannot be moved to another server. |
| Lookalike names (`nas.Ian`, Unicode) | Names are restricted to ASCII host characters and shown with non-ASCII as `<U+XXXX>`; a suggestion that fails the rule is shown as "(unreadable name)" and cannot be saved. |
| A compromised agent fills the directory | It cannot. Only an approver action on a web or app channel writes it; the agent API has no write path, and the directory is not in `list`, `which`, `status` or the agent audit view. |

### 8.8 Audit

`server_name_saved`, `server_name_added`, `server_name_replaced` (fingerprints, names, approver, channel, request id),
`server_name_removed` (from a new "Servers" table on the Policies tab, where names can be edited and removed), and
`servers_file_corrupt` / `servers_file_write_failed`. All are hidden from the agent audit API. `requested` for
`ssh_sign` gains `suggested_dest`.

## 9. `exec` cannot reach the server: answered directly, never prompted

Ryan: "if exec cannot access a server, we should send that information back in a different way from a denial and
suggest using ssh_sign mode instead." **Decision (Ryan): the approver is not prompted at all for a server that cannot
be reached, neither to approve nor to deny.**

### 9.1 Requirement

Before any approval card, notification or rule/grant claim exists for an `exec` request, the broker checks
reachability: the destination guard, the TCP connection, the SSH host-key probe, and (new) whether the server
accepts this key for this account (9.3). If any check fails, the broker answers the client directly with a distinct
`unreachable` result carrying a reason class and the `ssh_sign` hint. It audits the result and does nothing else:
no card, no notification, no denial, no denial cooldown.

### 9.2 What changes from today

Today the request is created at once and the probe runs in the background:

- An **unpinned** host whose probe fails gets a Deny-only card, and no notification. The agent sees a pending
  request, then a denial or expiry. That was deliberate: the agent could not learn whether an arbitrary host
  answers.
- A **pinned** host whose probe fails ends with `connect_failed` (no card), reported as `exec failed`, exit 3.
- **`auth_failed`** is only known after approval, at run time.

Ryan's decision drops the "agent cannot learn reachability" property for hosts the client names. The design keeps
the scan bounded instead:

- Only clients in `exec.clients` may use `exec` at all, for SSH keys they may use.
- The destination guard and `exec.probe_allow_cidrs` still run first.
- The probe rate limits stay (`probe_per_client` 30/min, `probe_overall` 120/min, 4 in flight per client, results
  cached 30 s or 5 s for a failure).
- The reason classes are coarse (below): "nothing answered" and "answered but not SSH" are one class.
- Every unreachable answer is audited (`exec_unreachable`), and more than 10 a minute from one client is
  audited `exec_probe_burst` and shown on the Clients tab.

Open question Q15 asks whether to also require `exec.probe_allow_cidrs` before unpinned hosts get the direct answer.

### 9.3 Checking the account before asking (auth pre-check)

"Is this key accepted for this account?" can be learned without signing anything. SSH public-key authentication
has a query step (RFC 4252, section 7): the client offers the public key without a signature, and the server
answers `SSH_MSG_USERAUTH_PK_OK` only if that key is authorized for that user. Stock OpenSSH does this query before
it asks its agent to sign.

The pre-check runs `ssh` with the usual fixed options against the pinned key, through a private agent that lists
the public key and **refuses every sign request**:

- The agent receives a sign request → the server answered PK_OK → `accepted`. The agent refuses, so no signature
  exists, no login happens and no command runs.
- ssh ends with "Permission denied (publickey)" and no sign request ever reached the agent → `rejected`.
- Anything else → `unknown` (the request goes on to the human; see 9.5).

Costs and limits:

- The server logs one failed publickey attempt per pre-check, which counts toward `MaxAuthTries` and tools such as
  fail2ban. The result is cached per (host key, port, account, login key): `accepted` for 10 minutes, `rejected` for
  1 minute. At most 5 uncached pre-checks run per server (host key) per 10 minutes, whatever the account, and each
  counts against the client's probe budget; past either, the pre-check is `unknown` and the human is asked. So an
  agent cannot cycle account names to map which accounts the key opens, or get the broker banned (added after the
  security review of step 12). OpenSSH 9.8+ also penalizes the broker's address for a few seconds after a
  rejected check (`PerSourcePenalties`); in that window a pre-check is `unknown` and a run may end `unreachable`.
- It does not catch failures after key acceptance: an expired or locked account, PAM refusing the session,
  `AllowUsers` evaluated late, `ForceCommand`, a full `MaxSessions`. Those surface at run time (9.5).
- It is on by default, with `exec.auth_precheck: false` to turn it off for servers where failed attempts matter
  more than prompts (Q16).

### 9.4 The result the client gets

Never `denied`. As built (step 12), it is not a new status word but the ordinary end of a run, so that a client that
does not know it still stops polling. The request is `released` with `label: "unreachable"`, and the reason sits in
an `unreachable` object. While the host check runs, the status is `checking`.

```json
{"status": "released", "exit_code": null, "stdout": "", "stderr": "", "truncated": false, "label": "unreachable",
 "unreachable": {"stage": "before_approval",
                 "reason": "no_answer" | "not_allowed" | "rate_limited" | "account_rejected" | "ssh_unavailable",
                 "host": "nas.lan", "port": 22, "account": "ryan",
                 "hint": "The broker could not reach this server. If your machine can reach it, connect from there with: asb ssh-agent -- ssh ryan@nas.lan"}}
```

`rate_limited` (the probe limits of 9.2) was added to the reason list while building it.

| `reason` | When | Hint |
|---|---|---|
| `no_answer` | DNS failure, connection refused or timed out, the port does not speak SSH, the probe timed out | use `asb ssh-agent -- ssh …` from your machine (the broker's network may not reach it) |
| `not_allowed` | the destination guard or `exec.probe_allow_cidrs` refused the address | the broker is not allowed to connect there; `asb ssh-agent` from your machine, if `ssh_hosts` allows the server |
| `host_key_changed` | **pinned** host whose probe presents a different key | none: a human must check and replace the pin on the key's Policies page. **This still prompts today and should keep prompting** (see below) |
| `account_rejected` | the auth pre-check says the server does not accept this key for this account | check the account name (`--user`), or the server's `authorized_keys`; `asb ssh-agent` uses the same key, so it will not help unless the account differs |
| `ssh_unavailable` | the broker's `ssh` / `ssh-keyscan` is missing (broker misconfigured) | none; tell the human |

`host_key_changed` is not reachability: the server answered and proved it is a different machine. It keeps today's
red `changed` card, because a human must decide on a possible man-in-the-middle. It is listed here only to say it
is **not** folded into `unreachable`. An unpinned host's first probe (`new`, `same_key_elsewhere`) also keeps its
card: the server answered, and the question is trust, not reachability.

The hint names the command form, never the hosts or keys `ssh_hosts` allows. The `ssh_sign` suggestion is skipped
when the key has `ssh_agent: off`, and the hint says the key is exec-only.

### 9.5 Failures that can only be known after approval

Some failures only show once the broker logs in with the approved signature:

- the host stops answering between the probe and the run;
- the account fails after key acceptance (locked, expired, PAM, `AllowUsers` evaluated after the key check, a full
  `MaxSessions`);
- the auth pre-check said `unknown` or is turned off.

These end in the same `unreachable` status with `"stage": "after_approval"` and the same reason classes. That adds
`account_refused` (key accepted, login refused) and keeps `host_key_changed` for `host_key_mismatch` at run time.
They are not denials: no denial cooldown, and the approver is not asked again. The approver sees the outcome in
History ("approved; could not reach the server: no answer"), and the app and web cards close as for any finished
request. No second notification is sent. A failed `account_rejected` or `account_refused` result also updates the
pre-check cache, so the next request for that account is answered before the human is asked.

Failures that are about the *command*, not the server (`timeout` of the remote command, `output_cap`, `internal`),
stay `released` with a `label`, exit 3, as today.

### 9.6 CLI

| Case | stderr | Exit |
|---|---|---|
| unreachable, before approval | `asb: exec: cannot reach ryan@nas.lan:22 (no answer). Nothing ran and nobody was asked.` then the hint line | **10** (new) |
| unreachable, after approval | `asb: exec: cannot reach ryan@nas.lan:22 after approval (account refused). Nothing ran.` then the hint line | **10** |
| denied | unchanged | 4 |
| command failed on the server | the remote exit code | the command's |
| broker-side failure of the run (`timeout`, `output_cap`, `internal`) | `asb: exec failed: LABEL` | 3 (unchanged) |

Exit 10 is new and documented in `cli.md` as "Could not reach the server (exec): nothing ran; try `asb ssh-agent`
if your machine can reach it". `asb guide` and the CLAUDE.md snippet get one line. Older clients that do not know
the `unreachable` status print `asb: exec failed: unreachable` and exit 3, because the result also carries
`label: "unreachable"` (built as described: step 13).

### 9.7 Audit

- `exec_unreachable`: request id, client, host, port, account, `stage`, `reason`, probe or run detail label
  (`timeout`, `dns`, `refused`, `not_ssh`, `rate_limited`, …), `auth_precheck` outcome.
- `exec_probe` and `exec_host_checked` are unchanged.
- `exec_auth_precheck`: host key, account, `accepted|rejected|unknown`, cached or not.
- `exec_probe_burst`: as in 9.2.

All are hidden from the agent audit API, but the client already received the `reason` class. History lists
before-approval unreachable requests under a filter that is off by default ("show requests that never reached
you"), so the main list stays the requests Ryan was actually asked about.

### 9.8 Ordering in the request flow

```
POST /v1/requests (exec)
  → intake checks (client in exec.clients, key, grammar)
  → probe (guard, TCP, host key)        fail → unreachable (no_answer / not_allowed), stop
  → host_state changed/new/same_key     → card as today (human trust decision)
  → pinned: auth pre-check              rejected → unreachable (account_rejected), stop
  → rate the command, rules, approval: allow, Always, grants
  → human card / notification
  → run                                 fail before the command starts → unreachable, after_approval
```

The agent waits on the same poll as today. `POST` still returns at once with a request id, and the request is
`checking` (not `pending`) until the probe and pre-check finish. A `checking` request is not listed to the approver,
not counted as pending for the human, and sends no notification.

## 10. Implementation plan

Each step is a separate PR with its tests; the broker keeps working between them.

Status (2026-12-14): built as stacked draft PRs, each on the one before: step 0 in #110 (with this design); steps
1-6 (broker core, dashboard and link page) in #111; steps 7-8 (approver API level 3, Linux and macOS apps) in #112;
step 9 in #113; step 10 in #114; step 11 in #115; step 12 in #116; step 13 in #117; step 14 (these docs) in #118.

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
   stdin script never covered by 2; any-client grant comes after this client's (legacy key: see 7.3).
4. **Create.** `decide_via` takes `grant_kind`; `grant_eligibility` becomes `grant_kinds(req)`; a kind not offered
   approves the request once and audits `grant_refused` (`reason: kind_not_offered`), as an ineligible grant did
   before (so a card or an app that is a step behind never blocks an approval); sessions and ws_message accept grants. Tests: every channel ×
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
9. **Server directory** (section 8). `serverdir.py`: the `servers.json` store, seeding from every key's
   `known_hosts`, name resolution (pinned > saved > suggested > none), the save / add / replace actions with their
   tick, the Policies tab "Servers" table, and the audit events. Tests: an unknown fingerprint with a trusted-looking
   suggestion is never rendered as known; a suggestion naming another key's server shows the mismatch banner;
   lookalike and non-ASCII names are refused; token channels cannot save; a corrupt file loses labels only.
10. **`asb ssh-agent hint`** (Rust CLI) and `--install-config`; the agent attaches `suggested_dest` only to a bind
    whose verified fingerprint equals the hint's. Tests: two parallel logins keep their own names; a stale hint
    (older than a few seconds) is dropped; an ssh without `KnownHostsCommand` sends nothing.
11. **exec naming and key-pinned grants**: the "same server as nas.lan" card and "remember as another name";
    grant targets become (host key, account). Tests: a grant on nas.lan covers 192.168.1.5 pinned to the same key,
    and covers nothing after the pin is replaced.
12. **Reachability before asking** (section 9): the `checking` state, the auth pre-check agent (lists the key,
    refuses every sign), the `unreachable` status with `stage` and `reason`, the pre-check cache, `exec_unreachable`
    / `exec_auth_precheck` / `exec_probe_burst`, and History's hidden-by-default filter. Tests (against
    `tests/fake_ssh/` and the real-sshd e2e in `tests/e2e_remote_exec/`): no card and no notification for a host that
    does not answer, a non-SSH port, a guard refusal or a rejected account; a pinned host with a changed key still
    gets the red card; the pre-check never produces a signature (the fake agent asserts it); an after-approval failure
    ends `unreachable`, not `denied`, with no cooldown; rate limits still apply to probes.
13. **CLI exit 10** and messages, `cli.md`, `asb guide` and the agent instruction snippet; an old client shown the
    new status falls back to exit 3.
14. **Docs.** `reference.md` (Standing approvals, Remote commands Approval, Decision channels, Approver app API),
   `risk.md` (ceiling), `cli.md` nothing (agents see no change), and a TLA+ note if the claim ordering changes the
   `tla/` model.

## 11. Decisions

Ryan answered the open questions on 2026-12-14. Where a question had a recommendation and he did not say otherwise,
the recommendation stands.

| # | Question | Decision |
|---|---|---|
| Q1 | Does option 4 cross modes? | **Yes.** It covers every kind of use for the credential (web, run-with-secret, sessions, held WebSocket messages; remote commands and SSH logins for a key). It is the separate, louder choice: the card lists the kinds, and it always takes a second tap. Still this machine only, the chosen time, and for `exec`/`ssh_sign` the pinned server and account (section 3.1). |
| Q2 | Option 4 on env covers scripts the broker cannot read? | **Yes**, with the card saying so. Option 3 still does not. |
| Q3 | exec / ssh pinned to server + account? | **Yes**, by host key and account. No "any server for this key" choice. |
| Q4 | Options 3 / 4 for any client? | **No**: this client only. The client toggle stays for option 2. |
| Q5 | Maximum duration | **60 minutes**, hard cap. Durations 5 / 15 / 30 / 60. |
| Q6 | App banner action | One "Approve, repeat 15 min" (option 2) banner action, **off by default**, set per approver (`approver_api.actions.repeat_minutes`). Push / HA / Telegram stay Approve / Deny. |
| Q7 | Revoke from the app | Not in this change. Policies and Clients tabs only. |
| Q8 | Default selection | Option 2 pre-selected on every card. No remembered choice. |
| Q9 | Use cap for option 2 | No use cap; time only. |
| Q10 | Retire the `read` scope | **Yes** for new grants; option 3 is the narrower choice. Migrated `read` grants keep their method filter until they expire. |
| Q11 | `KnownHostsCommand` hint | **Yes**: `asb ssh-agent --install-config` may add the line to `~/.ssh/config`. |
| Q12 | Server directory storage | A state file, `servers.json`, beside the audit log. |
| Q13 | New name for an already-pinned key (exec) | Ask once ("remember as another name for nas.lan"). |
| Q14 | exec grants pinned by host key | Yes: a grant on `nas.lan` covers `192.168.1.5` once it is pinned to the same key, and nothing after a rekey. |
| Q15 | Direct `unreachable` answer for unpinned hosts | Every host, rate limited and audited; set `exec.probe_allow_cidrs` to the home networks. |
| Q16 | Auth pre-check | On by default; `exec.auth_precheck: false` turns it off. |
| Q17 | History of requests answered before approval | Behind a filter, off by default. |
| — | Unreachable exec host | **Never prompts**, not even to deny (decided earlier; section 9). |
