# A native iOS approver app, with APNs delivery the broker can confirm

Status: **proposed** (2026-12-17). Reachability decided by Ryan: Tailscale now, a public Cloudflare route later
(section 3). The other open questions are in [section 10](#10-decisions-for-ryan). Written against `main` at
3a0a502; PR #122 (display acks, Focus breakthrough) and PR #123 (YOLO mode) are still open.

## 1. Why

Today the iPhone gets approval prompts through Safari Web Push, from the broker's Home Screen web app. On Dec 17
that path failed in two ways (`undelivered-approvals-report-2026-12-17.md`, `approver-app-missed-prompts-report-2026-12-17.md`):

- From 05:14 UTC the service worker reported no pushes at all, while Apple's Web Push service kept answering 2xx.
  About 15 prompts, at every risk level, never reached Ryan.
- Before that, pushes were often held until the *next* push woke the phone, typically the "expired" notice five
  minutes later.

The broker cannot see either failure: Apple accepting a push says nothing about the device, and the service worker's
beacons need a valid SSO cookie, so a missing beacon can also mean an expired session.

A native app fixes the parts we control:

| Problem | Web Push today | Native app |
| --- | --- | --- |
| Delivery path | Safari's Web Push, on Apple's terms for web apps | APNs, priority 10, `apns-push-type: alert` |
| Focus | Ryan must add the web app to every Focus | `interruption-level: time-sensitive` gets through Focus by default |
| Confirmation | SSO-bound beacon from the service worker | a receipt from the Notification Service Extension, per device, per prompt, no SSO |
| Buttons | Approve/Deny with the shared action token | Approve/Deny through the approver API with the OIDC token; Face ID for high risk |
| Pending list | the dashboard in Safari | native list with the same grant options as the card |

## 2. What gets built

**Broker** (all optional; nothing changes without config):

1. An `apns` notify transport (`secret_broker/apns.py`): token-based APNs over HTTP/2, signed with an Apple `.p8`
   key read from a secret file, like the other transports' tokens.
2. Device registration on the approver API: `GET/POST /v1/approver/devices`, `POST /v1/approver/devices/remove`,
   all with the approver's OIDC bearer token.
3. Delivery receipts: `POST /v1/approver/receipt`. Each push carries a fresh 128-bit receipt nonce for that device
   and request. The extension posts it back with what the device can do with the alert (the PR #122 vocabulary:
   `shown`, `breaks_focus`, `silenced`, `unknown`). No bearer token is needed: the nonce proves the push arrived,
   and a receipt can do nothing but mark it delivered.
4. A watchdog: a push with no receipt after `receipt_s` (default 30 s) is audited `apns_unconfirmed` and sent once
   more (the Dec 17 data showed a second push dislodging a stuck one).
5. Audit events (hidden from the agent audit API): `apns_device_registered`, `apns_device_removed`,
   `apns_send_failed` (device, HTTP status, Apple's reason), `apns_device_unregistered` (Apple said the token is
   gone: 410, `BadDeviceToken`, `Unregistered`; the device is dropped), `apns_delivered` (device, alert, latency)
   and `apns_unconfirmed`.

**iOS app** (`ios/ASBApprover`, iPhone first, iOS 17+), sharing `ASBApproverKit` with the Mac app:

- Sign-in: the same OIDC client, PKCE, `asb-approver://callback`, same broker URL discovery (`/approver/link`).
- Push registration: on sign-in and launch, registers its APNs token with the broker; signing out removes it.
- Notifications: the broker picks the category with the Mac app's rules (`PendingRequest.bannerButtons`), so a
  prompt has Approve and Deny only where the Mac banner would. Approve on a high-risk prompt opens the app and asks
  for Face ID or the passcode first (section 6).
- The pending list, with each request's details and the grant chips of the approval card: **How long** (Once and
  each offered duration) and **Covers** (each offered grant kind, in the broker's words). Always, Review and
  confirmation questions work as in the Mac app.
- A Notification Service Extension that posts the receipt and nothing else.
- A clear **Can't reach the broker** state with what to check (Tailscale), since APNs delivery works without the
  tunnel but the list and decisions do not.

**CI**: the `macos` workflow gains an iOS job: the Kit's tests on an iOS simulator, the app's unit tests, and an
unsigned simulator build of the app and extension.

## 3. Reachability (decided: Tailscale now, Cloudflare later)

The approver API lives on the client listener, `https://secrets-api.local.dibbleapps.com`, which is LAN-only. APNs
delivery does not need it: Apple's servers carry the prompt to the phone. Everything after that does: the receipt,
the pending list and its details, and the decision itself.

**Now: Tailscale.** `secrets-api.local.dibbleapps.com` resolves publicly to 10.0.0.100, and the tailnet's subnet
router (smart-home-services, VM 122) advertises 10.0.0.0/22, so an iPhone with Tailscale connected already reaches
it. Nothing new is exposed. What it needs:

- Tailscale on the iPhone, connected. Turn on **VPN On Demand** in the Tailscale app (Settings > VPN On Demand), so
  iOS reconnects it after a reboot or a network change.
- Off the tunnel, the prompt still arrives. Tapping Approve then fails, and the app says so: the notification
  action posts a local "Couldn't reach the broker; connect Tailscale and try again" notice, and the app shows the
  **Can't reach the broker** banner with the same advice. Nothing is decided.
- The receipt also needs the tunnel. A prompt delivered while Tailscale is off is reported `apns_unconfirmed`, so
  that audit event means "not confirmed", not "not delivered". Its resend is harmless (same collapse id, the
  notification is replaced, not duplicated).

**Later: a public route.** The app keeps the broker URL as a setting (with the `/approver/link` discovery), so a
public URL can replace the LAN one without a new build. Two shapes work, both behind the OIDC bearer check the
approver API already does:

- A dedicated hostname on the existing Cloudflare Tunnel that forwards only `/v1/approver/*` (a Cloudflare rule
  refusing every other path), so the agent API stays off the internet.
- Better, a broker option to serve the approver API on its own listener (port), and the tunnel pointing there:
  the path filter then lives in the broker, not in a dashboard rule. Not built here.

Cloudflare Access in front of it would need a service token in the app; the OIDC check already does that job.

## 4. What Ryan must provide

| Item | What it is | Where |
| --- | --- | --- |
| Apple Developer Program team | The paid membership the Mac app's Developer ID already uses; its Team ID (10 characters) | Membership details |
| App ID for the app | `io.github.rgregg.asb-approver.ios` (proposed) with Push Notifications, Time Sensitive Notifications and App Groups | Identifiers |
| App ID for the extension | `io.github.rgregg.asb-approver.ios.receipt` with App Groups | Identifiers |
| App Group | `group.io.github.rgregg.asb-approver` (the app and extension share the broker URL there) | Identifiers > App Groups |
| APNs auth key | a `.p8` file with its Key ID; downloadable **once** | Keys |
| Provisioning | Development (Xcode, automatic signing) for the first install; App Store for TestFlight | Profiles |
| Distribution | Xcode direct install first; TestFlight internal testing once it works | App Store Connect |

No Keychain sharing is needed: the extension holds no token (receipts need none), and the OIDC tokens stay in the
app's own Keychain item.

The exact portal steps are in `ios/ASBApprover/README.md` ("Apple developer portal").

**Direct install vs TestFlight.** A development build installed from Xcode on the Mac mini lasts a year, uses the
APNs **sandbox**, and needs the iPhone registered as a device. TestFlight needs an App Store Connect app record and
an upload key; internal testers need no review, builds expire after 90 days, and it uses APNs **production**. The
app tells the broker which environment its token belongs to, so one broker serves both.

## 5. Critical alerts vs time-sensitive

| | Time-sensitive | Critical |
| --- | --- | --- |
| Entitlement | `com.apple.developer.usernotifications.time-sensitive`, a checkbox on the App ID | `com.apple.developer.usernotifications.critical-alerts`, granted only on request |
| Apple approval | none | a request form; Apple grants it for health, medical, home security and public safety apps, and refuses most others |
| Focus | breaks through, unless Ryan turns Time Sensitive off for the app or the Focus | always breaks through |
| Ring/Silent switch | respected (no sound when silenced; the banner still shows) | plays sound even when silenced or in Do Not Disturb |
| Lock screen | stays on top for an hour | stays on top |

**Proposal: time-sensitive now.** It fixes the Focus half of the Dec 17 failure with no approval process. A
critical-alert request for an approval tool would most likely be refused, and a critical alert's sound overrides
the silent switch for every prompt, which is louder than this needs. If prompts are still missed with
time-sensitive and receipts in place, the receipts will show whether delivery or attention is the problem; ask then.

## 6. Face ID or passcode before approving

iOS offers two levels:

- `authenticationRequired` on a notification action: the action runs only on an unlocked device. From the lock
  screen, iOS asks for Face ID or the passcode first; on an unlocked phone it does not ask again.
- Opening the app and calling `LAContext.evaluatePolicy(.deviceOwnerAuthentication)`: always asks, with a reason
  string ("Approve github-token for laptop").

**Proposal, and why it is worth it:**

- Every Approve button (and every grant) requires an unlocked device. This is free: an approval that can be made
  from the lock screen of a phone left on a table is an approval anyone near it can make.
- A high-risk prompt's Approve opens the app and asks Face ID or the passcode, then sends the decision. A high
  rating is exactly the case where a reflex tap on a banner is costly; one extra glance there is cheap, and low and
  medium prompts stay one tap.
- Deny never asks: denying is always safe.
- In the app, a setting **Ask for Face ID**: *High risk only* (default) / *Every approval*.

The broker chooses a separate category for high-risk prompts (`ASB_APPROVE_DENY_CONFIRM`), so this holds even if
the extension does not run. This is a guard against mistakes and casual misuse, not a security boundary: the
boundary is the OIDC session in the Keychain. Making Face ID a boundary would mean storing the refresh token behind
`userPresence` access control, so every background token refresh needs Face ID; the extension and background
decisions could no longer refresh it. Not proposed.

## 7. Notification content

APNs payloads pass through Apple. The payload carries what Web Push carries today, and no more:

    {"aps": {"alert": {"title": "Secret request [HIGH]", "body": "github-token from laptop"},
             "category": "ASB_APPROVE_DENY_CONFIRM", "interruption-level": "time-sensitive",
             "mutable-content": 1, "thread-id": "asb", "sound": "default"},
     "asb": {"v": 1, "id": "<request id>", "dev": "<device id>", "rc": "<receipt nonce>", "risk": "high"}}

Never the summary, target, details, URL or the shared action token: the app decides through the approver API with
its OIDC token, like the Mac app. Headers: `apns-priority: 10`, `apns-expiration` at the request's expiry,
`apns-collapse-id` the request's tag, `apns-topic` the bundle id.

When a request settles (decided elsewhere, expired), the broker sends a passive replacement with the same collapse
id ("Approved", no sound, no buttons), so the stale prompt in Notification Center turns into a note instead of
offering buttons that would answer 410.

## 8. How it fits PR #122 (display acks)

PR #122 holds Web Push while a present device confirms it showed the prompt, using the `alert` values above. The
APNs receipt uses the same values and is per device and per request, so once #122 merges the receipt handler also
calls `Broker.display_ack` (one line, done when this branch rebases onto it). Until then a receipt is audited and
stops the watchdog, and nothing is held for it.

APNs is a normal transport (`type: apns`): it is held by `notify_presence` exactly like `webpush` while an
approval page or the Mac app shows the prompt.

## 9. Rollout

1. Merge with no config change: nothing happens.
2. Ryan does the portal steps (section 4), installs from Xcode, adds the `apns` transport next to `webpush`, and
   signs in on the iPhone with Tailscale on.
3. Run both for a week or two. `apns_delivered` against `webpush` beacons shows which path is reliable.
4. Remove the iPhone's Web Push subscription (Settings page, Revoke). Keep `webpush` for other browsers if wanted.
5. TestFlight through CI when the App Store Connect record and upload key exist.

## 10. Decisions for Ryan

1. **Bundle ids and app group** as in section 4, or others.
2. **Face ID policy**: high risk only by default, with an "every approval" setting (section 6).
3. **Critical alerts**: not requested now (section 5).
4. **Distribution**: Xcode direct install first, then TestFlight (needs an App Store Connect app record and an API
   key with the App Manager role for CI uploads).
5. **Receipts without a bearer token**, authenticated only by the per-push nonce (section 2, item 3). The
   alternative, the extension refreshing OIDC tokens in the background, races the app's own refresh-token rotation.
6. **Resend once when unconfirmed** (on by default, `resend_unconfirmed: false` turns it off).
