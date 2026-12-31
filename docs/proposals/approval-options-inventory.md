# Approval options inventory: every way to approve or decline, on every surface

Status: **decided 2026-12-30; being implemented.** Sections 1-7 are the inventory as read from `main` at bf94cf5
(2026-12-30): what each approval surface offered then, under which conditions, and where in the code that was
decided, then the inconsistencies. Section 8 is the model sketched for discussion; **section 9 is what Ryan decided
and what this repository now does** (and which parts are still to come). Where sections 1-8 and 9 disagree, 9 wins.

Not covered: client enrollment approvals (`/enroll/decide`, web only), and the agent-side CLI. **`asb` has no
approve or deny command**: the CLI only makes requests and waits (`crates/asb-cli/src/approval.rs`). Nothing in the
CLI or the agent API can decide a request or turn YOLO mode on.

## 1. The surfaces

| # | Surface | How it decides | Broker channel (`CHANNELS`, `secret_broker/broker.py:148`) |
|---|---|---|---|
| W1 | Web dashboard card (`/`) | form POST `/decide` (`broker.py:11911`) | `dashboard`: Always, grants, SSH rules |
| W2 | Approval link page `/a/<nonce>` (the link in every notification) | same controls as W1 (`_decision_controls`, `broker.py:9337`) | `link`: same as dashboard |
| W3 | Web push notification (browser, approval site's service worker) | POST `/push/decide` with the one-time token (`broker.py:11760`) | `push`: token only, no Always, no grants except the single "Allow N min" |
| N1 | Home Assistant actionable notification | POST `/v1/hooks/ha/decide` | `ha`: Approve/Deny only |
| N2 | Telegram inline buttons | callback `ASB|<action>|rid|token` (`notify.py:436`) | `telegram`: Approve/Deny only |
| I1 | iOS app: collapsed notification (banner, Lock Screen, Notification Center) | APNs category picked by the broker (`approver_api.apns_category`, `approver_api.py:472`); buttons call the app API | `app` |
| I2 | iOS app: expanded notification card (long press / pull down; PR #161) | Notification Content Extension calls the app API itself | `app` |
| I3 | iOS app: in-app request screen | app API | `app` |
| I4 | iPad | the same iOS app; I1-I3 apply unchanged (only the `device` label differs: `ipad:<name>`) | `app` |
| M1 | macOS app: banner | local notification, buttons = the iOS expanded card's (`ExpandedPrompt.actions`) | `app` |
| M2 | macOS app: menu-bar popover (request row) | app API | `app` |
| L1 | Linux app (`crates/asb-approver`): desktop banner | app API | `app` |
| L2 | Linux app: window / tray row | app API | `app` |
| Y | YOLO mode | the broker approves on the human's behalf | `yolo`: creates nothing standing |

All app surfaces (I, M, L) use `/v1/approver/*` (`secret_broker/approver_api.py`). The broker computes the list of
action ids each request offers (`offered_actions`, `approver_api.py:438`) and re-checks every decision against it
(`decide`, `approver_api.py:660`). The web card computes its own controls (`_decision_controls` / `_action_card`,
`broker.py:9337` / `9489`). Notifications get an action list from the notify action policy
(`notify.action_ids_for`, `notify.py:114`). Everything lands in `Broker.decide_via` (`broker.py:5558`), which
enforces the per-channel limits and the per-kind rules again.

## 2. The options (what an approval can create)

| Option | Internal name | Lasts | Created by | Covers |
|---|---|---|---|---|
| Deny / Decline | `deny` | - | every surface | this request |
| Approve once | `approve` | - | every surface (except where gated, see 4) | this request |
| Allow N min: this exact request | grant `exact` (option 2) | 5/15/30/60 min | W1, W2, apps; never notifications | same fingerprint (`approvalopts.fingerprint`) |
| Allow N min: up to this rating | grant `ceiling` (option 3) | 5/15/30/60 min | W1, W2, apps; the notification "Allow N min" button | same family, rated at or below; http/env/exec only, never a high or unrated request |
| Allow N min: anything with this credential | grant `any` (option 4) | 5/15/30/60 min | W1, W2, apps (second confirmation) | every kind of use of the credential set, this client |
| Every command / login on this host | grant `host` | 15/60/240 min (`timed_grants.host_durations`) | W1, W2, apps | exec or ssh_sign, pinned host key + account, this client, any risk |
| Every root command from this machine | grant `root` | 5/15/30/60 min | W1, W2, apps | sudo from this client |
| Always | standing approval (`standing`, vault metadata) | no expiry | W1, W2, apps | http/env, one credential, method class, up to `auto_approve_max` (or the rating it was made at) |
| Always, this script | standing approval bound to a script hash | no expiry | W1, W2, apps | env over an unchanged script |
| Always (session) | stored session rule (`auto_rules`) | no expiry | W1, W2, apps | later sessions within these hosts/methods/limits |
| Always (WebSocket message type) | type added to the credential's `allow_send` list | no expiry | W1, W2 only | every later message of that type, **any client** |
| Always: this host (SSH host rule) | `ssh_rules` | never / 30 / 90 days | W1, W2 only | SSH logins to that verified host+account |
| Approve and remember / replace host key | `exec_host=remember/replace` | permanent pin | W1, W2 only | pins the presented key for this host and port |
| Plan approval for a chosen time | plan | up to the requested duration | W1, W2 (any duration up to requested); apps (requested duration only) | the plan's listed calls |
| Apply selected / Apply all (proposals) | `apply` set, `proposal.all` | as proposed, or a shorter expiry | W1, W2 (per entry, expiry choice); apps (all entries, as proposed) | guidance text, auto-approve rules, read-only exec entries |
| Enter value / sign in / apply setup | credential request | permanent | W1, W2 entry page; apps only for a WebSocket setup change | a new or replaced credential |
| YOLO mode | `yolo` | 5 min - 8 hr (`yolo.py:39`) | W1/W2 Settings only (turn on); M2, L2 can turn it off; **I3 cannot show or turn it off** | almost everything for the window |

Two more things the task asked about, which are not approval options:

- **Hold** means two different things in the code. (a) The *review hold* (`Review.hold`, `approver_review.py:46`):
  the app may not approve right now (host key still being checked, text over 64K, a held WebSocket message already
  gone) and shows the sentence instead. (b) The *presence hold* (`Broker._presence_hold_set`, `broker.py:4688`):
  push notifications are held back while the approver is active on the dashboard or an app. Neither is a button.
- **Typed value**: only a credential request (`mode credential`, not a WebSocket setup change) needs a typed
  value, and only the web entry page `/credential/<id>` takes it (`credreq.card_actions_html`, `credreq.py:248`).
  Every app shows "Open to enter value" instead of Approve (`approver_review.needs_value`, `approver_review.py:434`).

## 3. Matrix A: which buttons each surface shows for an ordinary request

"Ordinary" = an http, env, ssh_sign or pinned-host exec request, one credential, rated low, grants on, default
config. Section 4 changes this per request kind.

| Option | W1/W2 web card | W3 web push | N1 HA / N2 Telegram | I1 iOS banner | I2 iOS expanded card | I3 iOS in-app (and iPad) | M1 Mac banner | M2 Mac popover | L1 Linux banner | L2 Linux window |
|---|---|---|---|---|---|---|---|---|---|---|
| Deny | "Deny" (secondary) | "Deny" | "Deny" | "Deny" | **"Decline"** | "Deny" | **"Decline"** | "Deny" | "Deny" | "Deny" |
| Approve once | "Approve once" under How long = Once | **no** when Allow is offered, else "Approve" | "Approve" | **no** when Allow is offered, else "Approve" | "Approve" | "Approve once" (How long = Once) | "Approve" | "Once" | **no** when Allow is offered, else "Approve" | "Once" |
| Allow N min (the default: option 3, else 2, approver's last N) | preselected How long chip + Covers chip; button "Allow for 30 min, this client only" | "Allow 30 min" | no | "Allow 30 min" (needs the `grant` device feature, else Approve) | **no** | preselected chips; button "Allow for 30 minutes" | **no** | "Allow 30 min" (prominent) | "Allow 30 min" | "Allow 30 min" |
| Other durations / kinds (exact, ceiling, any, host, root) | How long × Covers chips | no | no | no | no | How long × Covers chips | no | "For…" menu, one section per kind | no | "For…" menu |
| Who: this client / any client | chips, for `exact` and Always only | no | no | no | no | **no** (always this client) | no | **no** | no | **no** |
| Always | How long chip "Always" + one button; **no second tap** | no | no | no | no | chip + **confirmation dialog** | no | "Always…" + **confirmation dialog** | no | "Always…" + dialog |
| Always, this script | chip "Always, this script" | no | no | no | no | chip "Always (script)" + dialog | no | "Always (script)…" + dialog | no | yes + dialog |
| SSH host rule (+ expiry) | chip "Always: this host" + Expires chips | no | no | no | no | **no** | no | **no** | no | **no** |
| Review / More details | the card is the details | "Review" (opens the link page) | link | "Review…" (only for kinds with a review) | "More details" (always) | n/a | "More details" (always) | "Review…" (expands the row) | "Review…" | "Review…" |
| Open in browser | n/a | n/a | n/a | n/a | n/a | "Open on the approval site" | n/a | "Open in browser" | n/a | yes |
| Revoke active grants | Policies / Clients pages | no | no | no | no | list with Revoke | no | list with Revoke | no | list with Revoke |
| YOLO off | Settings | no | no | no | no | **no** | no | "Turn YOLO mode off" | no | "Turn YOLO mode off" |

Where decided: web card `broker.py:9337-9670`; web push buttons `broker.py:8553`; HA/Telegram `notify.py:306`,
`notify.py:403`; iOS banner categories `ios/ASBApprover/Sources/App/PromptNotifications.swift:31` with the broker's
choice `approver_api.py:472` and `apns.py:794`; iOS/Mac card `macos/ASBApproverKit/Sources/ASBApproverKit/ExpandedPrompt.swift:257`;
iOS in-app `ios/ASBApprover/Sources/App/RequestDetailView.swift:192` and `ApprovalChoices.swift`; Mac popover
`macos/ASBApprover/Sources/RequestRow.swift:220`; Linux banner `crates/asb-approver-core/src/text.rs:123`
and `session.rs:498`; Linux window `crates/asb-approver/src/window.rs:809`.

## 4. Matrix B: per request kind

Columns: **Web** = W1/W2 card. **Notif** = W3/N1/N2 token buttons. **iOS banner** = I1. **Card** = I2 and M1
(identical logic). **App** = I3, M2, L2 (the same `actions` list; they differ only in how they draw it, see
section 3). "grants" = the kinds `Broker.grant_kinds` returns (`broker.py:6038`).

| Kind / condition | Web | Notif | iOS banner | Card (I2, M1) | App (I3, M2, L2) | Decided at |
|---|---|---|---|---|---|---|
| **http** | Once; grants exact, ceiling (not when high), any; Always (one credential, auto-eligible); Who | Approve/Deny, or Allow N + Deny | Approve or Allow N, + Deny | Approve/Decline/More details, if `target_complete` and headers/body fully shown | Once, grants, Always | `grant_kinds` 6038, `always_allow_eligibility` 1272 |
| http `--store-as` | Approve/Deny only | Approve/Deny | Approve+Deny | Decline/More details only (`target_complete` false) | Approve/Deny | `approvalopts.family` returns None; `_target_partial` `approver_api.py:551` |
| http, details off with headers or a body | as http | as http | as http | Decline/More details only | as http | `_target_partial` |
| http, body binary / truncated / with a parse warning, or headers truncated | as http | as http | as http | Decline/More details only | as http | `ExpandedPrompt.httpDetails` (`ExpandedPrompt.swift:213`) |
| **env** (visible script) | Once; exact, ceiling, any; Always; Always this script (when a script binding exists); warning that the value is released | Approve or Allow N | Approve or Allow N | **Decline/More details only** whenever it runs a script or the line is over 200 chars | as Web minus Who | `grant_kinds`, `standing.script_binding`, `_target_partial` |
| env, script not visible (nested asb, `sh -c` file, stdin, venv) | Once; exact (if no stdin code), any; **no ceiling, no Always** ("Always not offered" grey chip with reason) | Approve or Allow N(exact) | same | Decline/More details only | Once, exact, any | `grant_kinds` (v["hidden"]), `always_allow_eligibility` |
| **exec**, pinned host, rated | Once; exact, ceiling (not high), host (15/60/240), any; no Always | Approve or Allow N | Review… + Deny (exec always has a review) | **Approve/Decline/More details** (approves from the review text, with Face ID / Touch ID) | Approve once / grants (incl. host); confirm for any/host | `offered_actions` 438, `_exec_grant_problem` 6163, `approver_review._exec` 191 |
| exec, host key still being checked | Deny only | no buttons | Deny | Decline/More details (hold) | Deny (hold text) | `exec_mod.deny_only_html`, `_exec` review hold |
| exec, unpinned / new port / same key elsewhere | Approve once, Approve and remember, Deny; no grants | **no buttons** (`no_buttons`, `broker.py:4549`) | Review… + Deny | Approve (once) / Decline / More details | "Approve once" only; no remember | `execmode.host_actions_html` 752, `decide_kwargs` 443 |
| exec, host key CHANGED | Approve once, tick + Approve and replace, Deny | no buttons | Review… + Deny | Approve (answers the "CHANGED, approve once anyway?" question) | "Approve once" with confirmation | same |
| exec, no rating yet | Approve once only (no grants: "no risk rating yet") | Approve | as exec | as exec | Approve only | `_exec_grant_problem` |
| **ssh_sign**, verified host | Once; exact, host, any; SSH host rule chip with Expires; Who | Approve or Allow N(exact) | Approve or Allow N | Approve/Decline/More details unless server-name mismatch | Once, exact, host, any; **no SSH host rule** | `grant_kinds`, `sshrules.ssh_rule_eligibility` 367 |
| ssh_sign, no verified host (SSHSIG, plain publickey) | Once; any | Approve | Approve | as above | Once, any | `fingerprint` returns None |
| ssh_sign, key set to `ask` | Approve/Deny only | Approve/Deny | Approve+Deny | as above | Approve/Deny | `_ssh_ask`, `grant_kinds` |
| **session** (http) | limits you may shorten; Once ("Approve session"); exact, any (no ceiling: high by code); Always = session rule | Approve opens with the requested limits | Approve or Allow N(exact) | Approve/Decline/More details | Once, exact, any, Always (session rule); **cannot shorten limits** | `_decision_controls` session branch, `session_always_eligibility` (`sessions.py:1335`) |
| session (WebSocket) | as http session | as above | as above | **Decline/More details only** (`target_complete` false) | as http session | `_target_partial` |
| **ws_message** (held frame) | "Send once"; exact, any; Always = add type to allow list (any client) | **no buttons** | Review… + Deny | "Approve" (= send once) | "Send once", exact, any; **no Always** | `BROWSER_ONLY` `approver_api.py:77`, `ws_allow_type_eligibility` (`wssessions.py:1413`) |
| **sudo** (root command) | Approve once; root grant (5-60 min, if `sudo.timed_grants` and client on `sudo.clients`) | **no buttons** | Review… + Deny | "Approve" (answers "Run this command as root…?") | "Run as root" + confirmation; root grant with both questions | `_root_grant_problem` 6084, `approver_review._sudo` 179 |
| **store** (`asb store`) | Approve/Deny | **Approve/Deny allowed** | Approve+Deny | Approve only when no allowed hosts in the change | Approve/Deny | `always_allow_eligibility`, `_target_partial` |
| **credential** request (value to type, OAuth) | "Review and enter value" / "Review and sign in" link + Deny | no buttons | "Open to enter value" + Deny | "Open to enter value" / Decline / More details | "Open to enter value" + Deny | `credreq.card_actions_html` 248, `needs_value` |
| credential: WebSocket setup change | "Review WebSocket setup" link + Deny | no buttons | Review… + Deny | "Approve" (answers the loosening question) | "Apply this setup" (+ confirmation when it loosens) | `approver_review._credential` 362 |
| **plan** | duration select (any up to requested); "Approve plan: N rules"; high tier: second step "Approve anyway" | no buttons | Review… + Deny | "Approve" (requested duration; answers the high-tier question) | "Approve plan: N rules" at requested duration; confirm for high | `plans.card_actions_html` 1764, `decide_kwargs` |
| **guidance** proposal | tick each entry; "Apply selected" / "Deny all" | no buttons | Review… + Deny | "Approve" = apply all | "Apply all N" + confirmation | `proposals.actions_html` 299 |
| **rules** proposal | tick entries or "Apply all (I have reviewed them)"; expiry select; "Apply selected" / "Deny all" | no buttons | Review… + Deny | "Approve" = apply all, as proposed | "Apply all N" + confirmation; expiry as proposed | `rulesprop.actions_html` 601 |
| several credentials | Once; exact, ceiling, any; **no Always** (reason shown) | as single | as single | as single | as Web minus Who | `always_allow_eligibility` |
| internal credential (summary key) | Once only | Approve | Approve | as single | Once | `_internal_hit` |
| client set to never auto-approve | Once only (no grants, no Always) | Approve | Approve | as single | Once | `grant_kinds`, `always_allow_eligibility` |
| YOLO on | nothing to decide (auto-approved) except store, credential, rules, guidance, plan, which still wait | - | - | - | - | `yolo.EXCLUDED` (`yolo.py:40`) |

Two more config knobs change every column:

- `timed_grants` (`grants.py:98`): `enabled`, `durations` (5/15/30/60), `max_minutes` (60), `max_risk`,
  `kinds`, `host_durations` (15/60/240). Off: no Allow/For/Covers anywhere.
- Notify action policy (`notify_actions`, per-transport `actions`, `approver_api.actions`): `approve_max_risk`
  (default `high`: Approve at every rating) and `deny`. It removes Approve (and Allow N) from W3, N1, N2, I1 and
  L1 above a rating. It does **not** reach I2 or M1 (see inconsistency 2).

## 5. Gating: what has to happen before an approval is sent

| Surface | Authentication | Extra check per approval | Second confirmation |
|---|---|---|---|
| W1/W2 | SSO header + CSRF + origin | none | option 4, host and root show a red warning while picked (no separate tap); high plan: "Approve anyway"; changed host key: a tick; rules proposal: "Apply all" tick. **Always has no second tap.** |
| W3 web push | one-time token (no SSO for the button) | none | none |
| N1, N2 | one-time token (+ HA hook key / Telegram allowed users) | none | none |
| I1 iOS banner | app's OIDC session | Approve and Allow N: **device unlock only** (`.authenticationRequired`); on an unlocked device nothing more. Deny: nothing | none |
| I2 iOS card | app's OIDC session | Approve: unlock **plus Face ID / Touch ID / passcode for this approval** (`NotificationViewController.swift:435`), fails closed | the review's question is shown on the card and the biometric check counts as "yes" |
| I3 iOS in-app | app's OIDC session | **none** ("the app is open, so the iPhone is unlocked", `AppModel.swift:494`) | dialog for Always, option 4/host/root, and every review question |
| M1 Mac banner | app's OIDC session | **Touch ID or the Mac's password** (`macos/ASBApprover/Sources/AppModel.swift:577`) | review question counts as answered |
| M2 Mac popover | app's OIDC session | none | dialogs as I3 |
| L1 Linux banner | app's OIDC session | none | none (only the default grant or Approve is offered) |
| L2 Linux window | app's OIDC session | none | dialogs as I3 |

## 6. Inconsistencies

1. **The main notification button means two different things.** On W3, I1 (with the `grant` feature) and L1 the
   first button is "Allow 30 min" (a ceiling or exact grant) and there is **no Approve-once** button at all. On I2
   and M1 the only approve button is "Approve" (once) and there is **no Allow**. So the same prompt approved from
   the collapsed iOS banner creates a 30-minute grant, and approved from the expanded card on the same device does
   not. (`notify.py:148`, `broker.py:8555`, `text.rs:123` vs `ExpandedPrompt.swift:257`.)
2. **The banner action policy is ignored by the card and the Mac banner.** `banner_actions` (the operator's
   `approver_api.actions` / `notify_actions`, e.g. `approve_max_risk: medium`) is honoured by I1 and L1
   (`AppModel.swift:792`, `session.rs:498`) but I2 and M1 build their buttons from `actions` only
   (`ExpandedPrompt.actions` uses `r.actions.contains(.deny)` and `approvable`, never `bannerActions`; the
   `expanded: true` path in `decideFromNotification` skips the banner check). A high request the operator wanted
   kept off banners can be approved from the expanded card or the Mac banner. The Face ID / Touch ID step makes
   this less risky, but it is a policy the config says exists and two surfaces do not apply.
3. **Reviewed kinds: banners say "read first", the card approves.** For sudo, exec, plan, guidance, rules, held
   WebSocket messages and WebSocket setup changes, the broker gives notifications **no buttons** and the iOS
   banner shows only "Review…", by design ("only the page shows enough", `approver_api.py:77`). Since #161 the
   iOS expanded card and the Mac banner show **Approve** for all of them (a root command, a plan, "apply every
   entry" of a rules proposal), with the text cut to what fits. Rules/guidance proposals on the card apply every
   entry with no per-entry choice.
4. **Biometric gating differs on every app surface.** iOS banner: unlock only. iOS card: unlock + Face ID. iOS
   in-app: nothing. Mac banner: Touch ID. Mac popover: nothing. Linux: nothing anywhere. The strongest check sits
   on the surface that shows the least (the card), and the in-app screen, which can create Always and option 4
   grants, has none.
5. **Second confirmation differs.** Web: Always is one tap; option 4/host/root only show a warning while picked.
   Apps: Always, option 4, host and root each open a dialog. The 2026-12 design said option 4 "always takes a
   second tap" (`approval-options.md` 3.1); the web card no longer does that.
6. **"Deny" vs "Decline" vs "Deny all".** The card (I2, M1) says Decline; everything else says Deny; proposals
   say "Deny all". "Review…" (iOS banner, Mac/Linux rows), "Review" (web push), "More details" (card), "Open in
   browser" (Mac/Linux), "Open on the approval site" (iOS) are five names for "show me more".
7. **Approve-once has six labels:** "Approve once", "Approve", "Once", "Send once", "Run as root", "Approve plan:
   N rules", "Apply all N", "Apply this setup", "Approve session". Some are useful (they say what happens); "Once"
   vs "Approve once" vs "Approve" for the same http request is not.
8. **Timed options have four presentations.** Web and iOS in-app: How long × Covers chips. Mac and Linux: "Once" +
   "Allow N" + a "For…" menu with one section per kind. Chip labels differ too: web "This request / Up to low /
   Anything on this credential / Every command here", iOS uses the broker's full sentence as the chip label, Mac
   uses it as a menu section header.
9. **Who (this client / any client)** is offered only on the web card (option 2 and Always). No app can make an
   any-client grant or Always; nothing says so in the app.
10. **Several web-only choices have no app equivalent and no "open the page for more" hint in the app:** SSH host
   rule, exec "remember"/"replace" host key, shortening session limits, a shorter plan duration, per-entry proposal
   selection and rule expiry, and Always on a held WebSocket message (`offered_actions` has no `always` for
   `ws_message` because it is a review kind). The review texts mention the page in some of these (ws_message,
   plan, exec changed key) but not all.
11. **"Always" names five different stored things**: a standing approval (http/env, this client by default), a
   script-bound standing approval, a session rule, a WebSocket allow-list type (**any client, always**, and not
   checked against "never auto-approve"), and an SSH host rule (with its own expiry). They differ in scope,
   expiry and where they are revoked, but share one chip.
12. **Durations differ by kind with no visible reason**: options 2-4 and root grants 5/15/30/60; host grants
   15/60/240; SSH host rules never/30/90 days; YOLO 5 min-8 hr; plans up to the requested time. The web "How long"
   row merges the grant lists, so picking 240 min hides every Covers chip but "Every command here".
13. **YOLO mode**: the Mac and Linux apps show "YOLO is on" and can turn it off; the iOS app neither shows it nor
   can turn it off.
14. **Store requests** are approvable from push/HA/Telegram buttons (not in `no_buttons`, `broker.py:4549`), even
   though storing is the one thing YOLO, grants and Always all refuse as "permanent".
15. **"critical" risk** is handled by the apps (`RequestRow.swift:382`, `RequestDetailView.swift:250`,
   `Notifications.swift`) and history, but the broker only has low/medium/high (`risk.py:24`). Dead value.
16. **Confirmation wording is composed in two places.** The broker sends `grant_confirm`, but the apps keep their
   own fallback questions (`Models.swift:464`) and their own Always questions (`RequestDetailView.swift:240`,
   `RequestRow.swift:372`), which the broker's design said apps should never do.

## 7. Options that look unused or redundant

- **Option 3 (`ceiling`) vs option 2 (`exact`)**: both are the "default Allow" depending on the rating; ceiling is
  hidden for high/unrated requests and never exists for ssh_sign, sessions or ws_message. Most approvers will not
  know which one "Allow 30 min" made.
- **`host` vs `any` on exec**: `any` on a pinned exec request already covers every remote command and SSH login
  on that host+account for the client; `host` covers the same remote commands at any risk with longer durations.
  The difference is ssh_sign coverage and 240 minutes.
- **Always vs `auto_approve` rules vs session rules vs ws allow list vs SSH host rules vs `exec.readonly` vs
  `approval: allow`**: seven lasting mechanisms, three of them reachable from a card chip called Always.
- **Legacy inputs kept for cached pages / old apps**: `approve_grant_<m>`, `approve_grant_any_<m>`, the
  `grant_kind` radio, plain `approve_always` / `approve_ssh_rule` (`broker.py:9670-9730`, `sshrules.py:232`); API
  levels 1-2 and `grant:<minutes>` (`approver_api.py:430`); `legacy` grant mode (`approvalopts.py`, `covers`).
- **`always_scope`** is sent only for sessions; the apps' Always dialog falls back to its own text otherwise.
- **HA and Telegram** only ever offer Approve/Deny, never Allow; web push does offer Allow. No config reason.

## 8. A simpler model to discuss (superseded by section 9)

Kept as written for the record; section 9 replaces it.

### 8.1 Every surface offers the same three things

1. **Approve** (this request, once).
2. **Deny**.
3. **More** (open the full card: the web link page, or the app's request screen).

Plus, where the broker offers a timed approval, **one** extra: **"Allow N min"**, always the same kind and duration
on every surface, and always *beside* Approve, never in its place. Everything else (other durations, other
coverage, Always, rules, host keys, limits, per-entry choices) lives only on the full card (web card and app
request screen), which draw the same chips.

### 8.2 One rule for when a quick surface may approve

A banner, card or notification button may approve only when: the broker says `target_complete`, the request kind
has no review, and the operator's `banner_actions` allows Approve at this rating. Otherwise it shows Deny + More.
This is the I1/L1 rule today; I2 and M1 would adopt it (fixing inconsistencies 2 and 3).
*Trade-off:* the #161 card stops approving root commands, plans and proposals from the notification; those go
back to "More". If Ryan wants the card to approve reviewed kinds, then the rule should be written once in the
broker (a `quick_approvable` flag in `request_view`) instead of each app deciding.

### 8.3 Collapse the timed kinds from five to three

| Keep | Meaning | Replaces |
|---|---|---|
| **This request** | exact repeat, N min | `exact` |
| **This kind of request** | same mode family, credential, client, (host for exec/ssh), any rating | `ceiling`, `host` |
| **Anything with this credential** | every use, N min, second confirmation | `any`; `root` becomes this on a root command |

*Trade-off:* losing the rating ceiling means a 30-minute "this kind" made on a low `ls` also covers a high command
on that host. That is what Ryan asked for in the original approval-options ask ("whatever you want with that
server + credential for the next 30 minutes"), and it is what `host` already does. One duration list for all
(e.g. 5/15/30/60/240) removes the hidden-chips problem.

### 8.4 Split "Always" by name

Keep one Always chip only where it means a standing approval (http/env). Show the others with their own names on
the full card: "Remember this host" (SSH host rule), "Allow this message type" (ws), "Save as session rule".
*Trade-off:* one more label to learn, but each says what is stored and where it is revoked.

### 8.5 One gating rule

Any approval from outside an open, unlocked app or signed-in web page (banner, card, lock screen) needs Face ID /
Touch ID / password; any approval that creates something lasting (timed or Always) needs it everywhere, or a
second confirmation on the web. Deny never needs it.
*Trade-off:* one more prompt in the iOS in-app screen and the Mac popover for Always/Allow; Linux has no biometric
API in the app today, so it would need a password prompt or "web only" for lasting approvals.

### 8.6 Smaller fixes regardless of the above

- One word for deny ("Deny") and one for more ("Review…" or "More details").
- The iOS app shows YOLO mode and can turn it off, as Mac and Linux do.
- Take `store` off notification buttons, like the other permanent kinds.
- Drop "critical" from the apps; drop the apps' own confirmation wording in favour of the broker's.
- Decide whether apps should ever offer "any client" (Who); if not, say "this client only" on the app card.

## 9. The decided model (2026-12-30)

Ryan's decisions, with the coordinator's later amendments of the same day (timed approvals have two kinds; SSH and
exec grants stay tied to the host; Always for every credential). They replace 8.3 and 8.4.

### 9.1 Two kinds, timed or Always

Every lasting approval is one of two kinds, made for N minutes (5/15/30/60, `timed_grants.durations`) or **Always**
(no expiry, until revoked), always for the requesting client only:

| Kind | `kind` | Covers | Replaces |
|---|---|---|---|
| **Up to this risk level** | `risk` | every use of this credential set by this client rated at or below this request's rating, whatever the verb, method or request type; never a script the broker cannot read; never an unrated request | `exact`, `ceiling`, `host`; on a root command it is the root grant |
| **Everything on this credential** | `any` | every use of this credential set by this client, whatever its rating (second confirmation) | `any` |

- **SSH logins and remote commands** (`ssh_sign`, `exec`): both kinds, timed and Always, stay pinned to the server's
  verified host key and the login account, as before. Every other credential is credential-wide.
- **Root commands** (`sudo`): the `risk` kind is the root grant (stored as kind `root`), every root command from that
  machine for N minutes. There is no `any` and no Always for a root command. It is never the default pick and never a
  quick place's first button (decided with the coordinator 2026-12-30; Ryan may change it).
- **Unrated requests** (no model verdict, "treated as high") get `any` (with its confirmation) or Once only, and a
  `risk` grant never covers one. An SSH login whose server is not verified likewise gets `any` only.
- **Always** has the same shape with no expiry. It is offered for web calls, run-with-secret, remote commands, SSH
  logins, sessions, held WebSocket messages and requests for several credentials, and replaces the SSH host rule as
  the card's and apps' way to say Always for a host. It is never offered on storing a credential, credential entry,
  plans or proposals.
- **Older approvals keep working** until they expire or are revoked: `exact`, `ceiling` and `host` grants, standing
  Always approvals (vault `standing`), session rules, WebSocket allow-list types and SSH host rules. Nothing offers
  them any more; no migration.

Checks that still withhold **Always** (each guards something real), for HomeBot to confirm with Ryan:

| Check | Kept / removed | Why |
|---|---|---|
| store, `store_as`, credential entry, plans, proposals | kept | a grant never covers storing a credential or a human-only kind |
| internal credential (the summary key) | kept | the key the broker itself uses |
| SSH key set to `ssh_agent: ask` | kept | that setting means every login asks |
| client set to never auto-approve | kept | the operator's setting for that client |
| `risk.auto_approve_max: none` for the client | kept | "auto-approve is off" |
| script not visible (env) | kept | an Always never covers a script the broker cannot read, even `any` |
| mode not in the credential's `auto_modes` (http, env) | kept | the operator's per-credential mode limit |
| unrated request | kept, narrowed | `any` only (with its confirmation), never `risk` |
| root command | kept | no standing approval may cover a root command |
| exec or ssh_sign with no pinned / verified host | **new** | an Always must be pinned to a host key and account |
| "only web and run-with-secret" | removed | Always now covers every kind of use |
| several credentials | removed | the grant is for exactly that set |
| "already always-allowed" (`approval: allow`) | removed | a grant is separate from that legacy setting |
| backend cannot write vault metadata | removed | Always grants live in `grants.json`, not the vault |

### 9.2 One quick prompt everywhere (to come)

The quick places (iOS banner and expanded card, iPad, Mac banner, Linux banner, web push, and Home Assistant and
Telegram where they can) show the same thing: the credential, the host, the AI description and the risk level, then
**Allow for 30 min** (the `risk` kind at the request's rating, the approver's last duration), **Deny** and **More
options** (the full request). Where no timed grant exists for the request, the first button is **Approve**, never
hidden; a credential request that needs a typed value shows **Open to enter value** + Deny + More options; a root
command, and a request rated high (where "up to this rating" covers nearly everything on the credential), show
Approve + Deny + More options (decided with the coordinator 2026-12-30, pending Ryan; `Broker.quick_grant_ok`). The
card's default pick follows the same rule. The broker decides this once (a `quick` field in the request view);
the apps drop their own variants. The operator's notify action policy applies the same way on every quick place.

### 9.3 Every choice in the apps (to come)

The web page is only for entering new credentials (typed values, OAuth sign-in). Every other choice is possible from
the apps' full view: remembering or replacing a host key, shortening session limits, a shorter plan duration,
selecting proposal entries and rule expiry, and every timed and Always choice above.

### 9.4 No biometric checks; one set of words

No Face ID, Touch ID, passcode or password check on any approval: a signed-in app session is enough. "Deny"
everywhere (never Decline), and "More options" as the one name for more. Also from 8.6: the iOS app shows YOLO mode
and can turn it off; the apps drop the unused "critical" risk value; the apps use the broker's confirmation wording.

### 9.5 Where it is implemented

- **Broker, the grant model** (this change): the two kinds and Always in `grants.py`, `approvalopts.py` and
  `Broker._grant_create` / `_grant_claim` / `grant_kinds` / `always_kinds`; the web card (`_action_card`: How long =
  Once, durations, Always; Covers = Up to <rating>, Everything on this credential; no Who; no SSH host rule chip);
  the app API at level 4 (`grant:<kind>:<m>`, `always:<kind>`, `always_labels`, `always_confirm`, `always_grants`),
  with level 3 (the current apps) seeing `risk` as `ceiling` (`root` on a root command) and no Always.
- **To come:** the broker's `quick` field and quick buttons (9.2); the app API for the remaining web-only choices
  (9.3); the iOS, iPad and Mac apps; the Linux app.
