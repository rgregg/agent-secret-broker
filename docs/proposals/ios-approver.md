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
| Buttons | Approve/Deny with the shared action token | Approve/Deny through the approver API with the OIDC token; Approve needs the iPhone unlocked |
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
4. A watchdog, with PR #125's web-push semantics: the nonce is registered before the push goes out (a fast receipt
   is never lost); a push to a device whose receipts reach the broker, with no receipt after `receipt_s` (default
   30 s), is audited `apns_unconfirmed` and sent once more unless the request settled (the Dec 17 data showed a
   second push dislodging a stuck one); 3 missed prompts in a row stop the follow-up for that device
   (`apns_watch_stopped`) until its next receipt. Notices (YOLO mode, enrollments) carry no nonce.
5. Audit events (hidden from the agent audit API): `apns_device_registered`, `apns_device_removed`,
   `apns_send_failed` (device, HTTP status, Apple's reason), `apns_device_unregistered` (Apple said the token is
   gone: 410 `Unregistered`, and the device did not register again since; it is dropped), `apns_delivered` (device,
   alert, latency), `apns_unconfirmed`, `apns_watch_stopped` and `apns_receipt_flood` (junk receipts from a peer;
   only misses are counted, so a real receipt is never refused).

**iOS app** (`ios/ASBApprover`, iPhone first, iOS 17+), sharing `ASBApproverKit` with the Mac app:

- Sign-in: the same OIDC client, PKCE, `asb-approver://callback`, same broker URL discovery (`/approver/link`).
- Push registration: on sign-in and launch, registers its APNs token with the broker; signing out removes it.
- Notifications: the broker picks the category with the Mac app's rules (`PendingRequest.bannerButtons`), so a
  prompt has Approve and Deny only where the Mac banner would. Approve needs the iPhone unlocked (section 6).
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
  that audit event means "not confirmed", not "not delivered". The extension shows the banner after at most 2 s
  whether or not the receipt got through, and after 3 missed prompts in a row the broker stops resending to that
  iPhone until a receipt arrives again, so a phone off the tailnet does not get every prompt twice.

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
| Apple Developer Program team | TaskTask LLC, `2J65944APQ`: the Mac app's Developer ID team and the TaskTask iOS app's | Membership details |
| App ID for the app | `com.ryangregg.asb-approver.ios` with Push Notifications, Time Sensitive Notifications and App Groups | Identifiers |
| App ID for the extension | `com.ryangregg.asb-approver.ios.receipt` with App Groups | Identifiers |
| App ID for the expanded notification | `com.ryangregg.asb-approver.ios.content` with App Groups (added later) | Identifiers |
| App Group | `group.com.ryangregg.asb-approver` (the app and extension share the broker URL there) | Identifiers > App Groups |
| APNs auth key | a `.p8` file with its Key ID; downloadable **once** | Keys |
| Provisioning | Development (Xcode, automatic signing) for the first install; App Store for TestFlight | Profiles |
| Distribution | Xcode direct install first; TestFlight internal testing once it works | App Store Connect |

No Keychain sharing is needed: the extension holds no token (receipts need none), and the OIDC tokens stay in the
app's own Keychain item.

The team and ids live in one place, `macos/Signing.xcconfig`, which both apps' projects include: `ASB_TEAM_ID`,
`ASB_BUNDLE_ID` (the Mac app's, kept as `io.github.rgregg.asb-approver` so its updates and notification settings
survive) and `ASB_IOS_ID_PREFIX` (`com.ryangregg.asb-approver`, the team's iOS scheme, as in the TaskTask iOS app):
the iPhone app is `$(ASB_IOS_ID_PREFIX).ios`, its extension `$(ASB_IOS_ID_PREFIX).ios.receipt`, the group
`group.$(ASB_IOS_ID_PREFIX)`. A gitignored
`macos/Signing.local.xcconfig` or `xcodebuild` arguments override them without a code change. The Mac release job
checks its Developer ID certificate belongs to `ASB_TEAM_ID`.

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

## 6. Unlock before approving

Decided: an Approve button runs only on an unlocked iPhone (`authenticationRequired` on the notification action).
From the Lock Screen, iOS asks for Face ID or the passcode first; on an unlocked iPhone it does not ask again, at any
risk level, and the app asks nothing more. Deny works from the Lock Screen: denying is always safe.

An earlier draft also asked for Face ID in the app before a high-risk approval, with an "every approval" setting.
Ryan chose not to: an unlocked iPhone is enough. The security boundary is the OIDC session in the app's Keychain
either way.

## 7. Notification content

APNs payloads pass through Apple. The payload carries what Web Push carries today, and no more:

    {"aps": {"alert": {"title": "Secret request [HIGH]", "body": "github-token from laptop"},
             "category": "ASB_APPROVE_DENY", "interruption-level": "time-sensitive",
             "mutable-content": 1, "thread-id": "asb", "sound": "default"},
     "asb": {"v": 1, "id": "<request id>", "dev": "<device id>", "rc": "<receipt nonce>", "risk": "high"}}

Never the summary, target, details, URL or the shared action token: the app decides through the approver API with
its OIDC token, like the Mac app. Headers: `apns-priority: 10`, `apns-expiration` at the request's expiry,
`apns-collapse-id` the request's tag, `apns-topic` the bundle id.

When a request settles (decided elsewhere, expired), the broker sends a passive replacement with the same collapse
id ("Approved", no sound, no buttons), so the stale prompt in Notification Center turns into a note instead of
offering buttons that would answer 410.

## 8. How it fits the display acks (PR #122)

APNs is a normal transport (`type: apns`) in `notify_presence.transports`: while an approval page or the Mac app
is present and confirms with a display ack that it shows the prompt, the iPhone push is held like `webpush`, and
sent when that device goes away or after `ack_s` without an ack.

The APNs receipt uses the same `alert` values but does not call `Broker.display_ack`: it arrives after the push
was sent, from an iPhone that is not long-polling, so it could not hold anything. It is audited
(`apns_delivered`) and stops the resend watchdog.

## 9. Rollout

1. Merge with no config change: nothing happens.
2. Ryan does the portal steps (section 4), installs from Xcode, adds the `apns` transport next to `webpush`, and
   signs in on the iPhone with Tailscale on.
3. Run both for a week or two. `apns_delivered` against `webpush` beacons shows which path is reliable.
4. Remove the iPhone's Web Push subscription (Settings page, Revoke). Keep `webpush` for other browsers if wanted.
5. TestFlight through CI when the App Store Connect record and upload key exist.

## 10. Decisions for Ryan

1. **Team, bundle ids and app group**: decided, the Mac app's team and scheme (section 4).
2. **Face ID**: decided, none beyond an unlocked iPhone (section 6).
3. **Critical alerts**: not requested now (section 5).
4. **Distribution**: Xcode direct install first, then TestFlight (needs an App Store Connect app record and an API
   key with the App Manager role for CI uploads).
5. **Receipts without a bearer token**, authenticated only by the per-push nonce (section 2, item 3). The
   alternative, the extension refreshing OIDC tokens in the background, races the app's own refresh-token rotation.
6. **Resend once when unconfirmed** (on by default, `resend_unconfirmed: false` turns it off).
