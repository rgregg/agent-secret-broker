# ASB Approver for iPhone and iPad

An iPhone and iPad app (iOS and iPadOS 17 or later) that gets the broker's approval prompts through Apple's push service (APNs), lets you
approve or deny them from the notification, and shows the pending list with the approval card's choices (how long,
what it covers). It signs in with the same OpenID Connect client as the Mac app and shares its code
(`macos/ASBApproverKit`). The design, and why it replaces the Home Screen web app, is in
`docs/proposals/ios-approver.md`.

**Anyone who can unlock this iPhone or iPad can approve your agents' requests from it.**

On an iPad it works the same way: each iPad registers its own APNs token with the broker and gets its own prompts,
notification buttons and cleanup (a prompt decided elsewhere disappears there too), and Settings lists it as
"This iPad". It runs in any orientation and in Split View, Slide Over and Stage Manager; on a wide screen the lists
and forms keep a readable width instead of stretching across the display. The broker's audit log labels its
decisions `ipad:<name>` (an iPhone's are `iphone:<name>`).

## How it works

- The broker's `apns` notify transport pushes each prompt straight to Apple: title and credential names only, as
  time-sensitive (it gets through Focus). The buttons are the quick prompt, the same in every quick place (the
  banner, the expanded card, the Mac's banner), decided by the broker (`quick`): **Allow for 30 min** (up to this
  request's rating, where a timed approval may be a one-tap choice), else **Approve**, or **Open to enter value**
  for a value typed on the approval page; then **Deny**; then **More options**, which opens the app on the request,
  where every other choice is.
- No approval asks for Face ID, Touch ID or the passcode, on the Lock Screen either (Ryan's decision, 2026-12-30):
  anyone holding the iPhone can approve or deny a pending prompt from its notification. The four facts (credential,
  host, the AI's description, risk) are what a quick place decides on.
- On the Lock Screen, iOS's default **Show Previews: When Unlocked** hides the credential names ("Approval needed").
  With **Always**, the names show there, and so does the expanded notification: anyone holding the locked iPhone
  can long-press a prompt and read the whole request (the command, the URL, the review). Keep **When Unlocked** if
  that matters to you.
- **Expanded notification.** Long-press a prompt (or pull it down) and it opens in place: the app's Notification
  Content Extension fetches the request from the broker (a spinner until it has it) and shows it in a compact card,
  most important first: what kind of request it is (HTTP, remote command over SSH, root command, session, ...) with
  its risk and the time left, the credential, what it does (the AI's summary, enough on its own), a review's
  question, the client, machine and host, then what an approval is of (the review, else the method and URL with
  headers and body, or the exact command). The notification cannot scroll, so a card too tall for the screen with
  its buttons shows what fits in that order, cuts the rest, and says **More options** shows all of it; it works the
  same on an iPhone or an iPad, upright or on its side, and at large text sizes. The buttons are the quick prompt's
  (the main one, **Deny**, **More options**); other timed approvals, Always and every other choice are in the app.
  How long a request is never takes the main button away. A review that asks a question (a root command's "Run this
  as root?", a proposal's "Apply it?") shows the question on the card, and the tap answers it. Only what the broker
  holds has no main button, with a line saying why: a value to type (**Open to enter value** takes its place), a
  hold (a host key being checked), a warning about which machine it is. The extension sends
  the decision itself, the way the app does (same session, same `device` label, the review's digest), then removes
  the notification. A request decided elsewhere or expired says so, with no buttons; when the broker cannot be
  reached it says that instead, and the banner's own buttons stay (they go to the app, which posts "Not sent" if it
  cannot reach the broker either). Tapping the notification's body opens the app on the request, as before.
- The request's page has every choice the approval page has but typing a value (approver API level 5, `choices`):
  remember or replace a remote command's host key (replacing asks the broker's question first), shorten a session's
  limits, approve a plan for less time, pick which of a proposal's entries to apply (only some asks the broker's
  question instead of the review's) and shorten their expiry. They start at the page's most literal choice and go
  with Approve once; the broker checks each one again.
- The extension uses the app's session: the tokens live in their own Keychain item in the app group (the app copies
  them there the first time it runs after this update, so open the app once after updating). Before a token refresh
  either side takes a short lease in the group's container (a file lock held only while it reads or writes, never
  across the network) and reads the store first, so a rotated refresh token is never spent twice. Each sign-in has
  its own session id: a refresh that ends after a sign-out or a new sign-in is dropped, and the extension never
  sends a decision with a session other than the one it showed the request with. Signing out removes it for both.
- YOLO mode and client enrollments arrive as plain notices: no buttons, no receipt, never resent.
- The app's Notification Service Extension posts a delivery receipt for each prompt, so the broker's audit shows
  `apns_delivered`, or `apns_unconfirmed` when none came (it then sends the prompt once more). The banner waits at
  most 2 seconds for that post. The broker follows up only an iPhone whose receipts reach it, and stops after 3
  missed prompts in a row until the next receipt, so with Tailscale off prompts are not sent twice.
- Decisions, the list and its details go to the broker's client API with your OIDC token, like the Mac app.
- Under the list, **History** shows the last few finished requests (approved, denied, expired) in local time, as the
  approval site's History does; each opens what it covered: credentials, request or command, the approval scope
  chosen, who decided and when, and the details the broker still keeps (`GET /v1/approver/history`).
- On a request, Deny and the approve button the setting chips choose stay pinned at the bottom of the screen.

### Away from home

The client API is LAN-only, so away from home the iPhone reaches it through **Tailscale**. Install Tailscale, sign in
to the tailnet, and turn on **VPN On Demand** in the Tailscale app so it reconnects by itself. Prompts arrive without
it; viewing and deciding need it. Without it, a notification button posts "Not sent" and the app shows **Can't reach
the broker**. The broker URL is a setting (sign out and in again to change it), so a public route can replace the LAN
one later without a new build.

## Build

Xcode 16 or later and [XcodeGen](https://github.com/yonaskolb/XcodeGen). The project, Info.plists and entitlements
are generated, never checked in.

    brew install xcodegen
    xcodegen --spec ios/ASBApprover/project.yml
    open ios/ASBApprover/ASBApprover.xcodeproj

CI (`.github/workflows/macos.yml`, job `ios`) runs the Kit's tests, the app's unit tests and its UI tests on an iOS
simulator, and builds the app for a device without signing. The UI tests (`UITests/`) long-press a prompt
notification the app posts (Debug builds only: `-asb-test-notification`, optionally `exec-script` or
`exec-script-long`) and check that the expanded notification's card shows with Approve, Deny and More options. They run at
the default text size, XXXL and accessibility XXXL. `.github/workflows/testflight.yml` signs and uploads it (see Install).

The team and ids are in `macos/Signing.xcconfig`, which the Mac app uses too: `ASB_TEAM_ID` (`2J65944APQ`) and
`ASB_IOS_ID_PREFIX` (`com.ryangregg.asb-approver`): the iPhone app is `$(ASB_IOS_ID_PREFIX).ios`, its extensions
`$(ASB_IOS_ID_PREFIX).ios.receipt` and `$(ASB_IOS_ID_PREFIX).ios.content` and the app group `group.$(ASB_IOS_ID_PREFIX)`. The Mac app keeps its own bundle id,
`io.github.rgregg.asb-approver` (`ASB_BUNDLE_ID`): changing it would break its updates and notification settings,
so the two differ. To build under another team, put `ASB_TEAM_ID` and `ASB_IOS_ID_PREFIX` in
`macos/Signing.local.xcconfig` (gitignored) or pass them to `xcodebuild`.

### Screenshots

A Debug build has a demo mode with fixed requests and history and no broker: launch it with `-ASBDemo list`
(`request`, `requestExpanded`, `requestAdvanced`, `requestError`, `history`, `historyDetail`, `settings`; for a request
opened from a notification on a slow network, `requestLoading`, `requestSlow`, `requestFailed`, `requestGone`,
`requestDelayed` (a demo fetch that answers after 6 seconds) and `listLoading`; and the expanded notification's view:
`expanded`, `expandedExec`, `expandedLoading`, `expandedSettled`). `ios/ASBApprover/screenshots.sh APP OUT` runs it on an iPhone SE and the
newest Pro Max, light and dark, at the default and a large text size, plus the largest accessibility size for the
request screens, and on the newest 13-inch iPad Pro (portrait); CI does that on every pull request
(job `ios-screens`, artifacts `ios-screenshots` and `ios-screenshots-ipad`). Release builds leave the demo out.

## Apple developer portal (once)

Everything goes under **TaskTask LLC (`2J65944APQ`)**, the team of the Mac app and the TaskTask iOS app. The ids
come from `macos/Signing.xcconfig`. At <https://developer.apple.com/account>, **Certificates, Identifiers & Profiles**; about
15 minutes. Where an identifier already exists, reuse it and just check its capabilities.

| Create | Identifier | Capabilities |
|---|---|---|
| App Group | `group.com.ryangregg.asb-approver` | n/a |
| App ID (App) | `com.ryangregg.asb-approver.ios` | Push Notifications, Time Sensitive Notifications, App Groups (the group above) |
| App ID (App) | `com.ryangregg.asb-approver.ios.receipt` | App Groups (the group above) |
| App ID (App) | `com.ryangregg.asb-approver.ios.content` | App Groups (the group above) |
| Key | `ASB APNs` | Apple Push Notification service: Sandbox & Production, Team Scoped |
| Device | your iPhone's UDID | n/a |

1. **Identifiers, +, App Groups.** Description `ASB Approver`, identifier from the table. Register.
2. **Identifiers, +, App IDs, App.** Explicit bundle id `com.ryangregg.asb-approver.ios`, tick the three
   capabilities. Register, open it again, **App Groups, Configure**, tick the group, Save.
3. The same for `com.ryangregg.asb-approver.ios.receipt` and for `com.ryangregg.asb-approver.ios.content` (the
   expanded notification), each with **App Groups** only (configure the same group).
   The TestFlight workflow now does steps 2 and 3 itself, except the group: before each archive it registers any
   missing App ID and turns on any missing capability (`asc-ids.swift`, with the workflow's App Store Connect key),
   so a new extension needs no visit here. Apple's API cannot assign the App Group to an App ID; the export's
   automatic signing adds it when it makes the profile, and if the export fails saying the profile lacks
   `group.com.ryangregg.asb-approver`, open the App ID here, **App Groups, Configure**, tick the group, Save, and
   run the workflow again. Time Sensitive Notifications on the app's App ID is still ticked by hand.
4. **Keys, +.** Name `ASB APNs`, tick **Apple Push Notification service (APNs)**, **Configure**: Sandbox &
   Production, Team Scoped (All Topics). Register, **Download** the `.p8` (only once) and note the **Key ID**. A key
   of its own, rather than one TaskTask already uses, means revoking either never breaks the other.
5. **Devices, +.** The iPhone's UDID (Finder shows it when the iPhone is connected: click the line under its name).
   Skip it if the iPhone is already registered for TaskTask development. CI's automatic signing needs the team to
   have at least one registered device, even for a TestFlight build.

The Mac app keeps its own App ID, `io.github.rgregg.asb-approver` (`macos/ASBApprover/README.md`); nothing here changes it. No
provisioning profiles by hand: in Xcode, Settings, Accounts, add the Apple ID that is in the team; Xcode's automatic
signing makes them on the first Run.

### Put the key on the broker

Copy the `.p8` next to the broker's other secrets (on VM 122, `/opt/stacks/secret-broker/secrets/apns-key.p8`,
mode 0600, readable by the broker's user) and add a transport beside `webpush`; `key_file` is the path the broker
sees, inside its container:

    "notify": [
      {"type": "webpush"},
      {"type": "apns", "team_id": "2J65944APQ", "key_id": "<Key ID>",
       "key_file": "/run/secrets/apns-key.p8", "topic": "com.ryangregg.asb-approver.ios"}
    ]

`approver_api` must be configured (the app registers and decides through it). Restart the broker;
`GET /v1/approver/config` now includes `apns_topic`.

## Install

### TestFlight

CI (`.github/workflows/testflight.yml`) archives the app on the Mac mini runner, signs it with Xcode's cloud-managed
distribution certificate and uploads it to TestFlight on every `v[0-9]*` tag, or when run by hand from `main` (Actions, testflight,
**Run workflow**; or `gh workflow run testflight.yml`). The build number always increases; the version is the tag's.
Without its three secrets the workflow is skipped. A TestFlight build takes production APNs tokens, and the broker
sends them to `api.push.apple.com`. Once, about 15 minutes:

1. **App record.** <https://appstoreconnect.apple.com>, **Apps**, **+**, **New App**: platform iOS, name
   `ASB Approver` (any free name), primary language English (U.S.), bundle id `com.ryangregg.asb-approver.ios`, SKU
   `asb-approver-ios`, user access Full Access. Create.
2. **API key.** **Users and Access**, **Integrations**, **App Store Connect API**, **Team Keys**, **+**. Name
   `ASB CI`, access **Admin**: cloud-managed distribution signing refuses any lower role (App Manager can upload but
   not sign). Generate, then **Download API Key** (only once), and note its **Key ID** and the **Issuer ID** shown
   above the list.
3. **Environment secrets, yourself.** GitHub, the repo, **Settings**, **Environments**, **testflight** (it exists,
   limited to `main` and `v[0-9]*` tags, so a workflow on any other branch cannot read the key), **Environment
   secrets**, **Add environment secret**, three times: `ASC_KEY_ID` (the Key ID), `ASC_ISSUER_ID` (the Issuer ID),
   `ASC_KEY_P8` (the whole `.p8` file opened in a text editor, from `-----BEGIN PRIVATE KEY-----` to
   `-----END PRIVATE KEY-----`). Not as repository secrets. Never paste them into a chat or give them to an agent.
   Then delete the downloaded `.p8` or keep it in your password manager. An Admin key can do almost anything in App
   Store Connect: if it is ever exposed, revoke it at once under **Users and Access**, **Integrations**, **App Store
   Connect API** (**Revoke**), then make a new one and replace the secrets.
4. **First build.** Actions, **testflight**, **Run workflow** on `main` (or push a `v[0-9]*` tag). Once it is green, App Store
   Connect needs a few minutes to process the build.
5. **Internal tester.** App Store Connect, the app, **TestFlight**, **Internal Testing**, **+** next to the heading:
   group `Me`, tick **Enable automatic distribution**, add yourself (your account must have a role in the team).
   Internal builds need no review and expire after 90 days, so a release at least every 90 days keeps it installed.
6. **iPhone and iPad.** On each, install **TestFlight** from the App Store, sign in with the same Apple Account, open the
   invitation (email, or it shows in TestFlight), **Install**. Later builds arrive there; turn on automatic updates
   in TestFlight to get them without asking.

The runner needs no certificate or keychain: CI archives unsigned, signs the archive ad hoc with the app's
entitlements (`ios/ASBApprover/sign-archive.sh`), and the export signs it for the App Store with the cloud-managed
distribution certificate. To try a change without sending a build, run the workflow from `main` with **upload**
off: it stops after checking the exported app.

### From Xcode (development)

Connect the iPhone, pick it as the run destination, Run (the team is already set). A development build uses the APNs
sandbox and lasts a year; the app tells the broker which service its token belongs to, so a development install and
a TestFlight install can both be registered.

## First run

1. Tailscale on (VPN On Demand), or be on the home network.
2. Open the app, type the approval site's address (`https://broker.dibbleapps.com`) or the client URL, sign in.
3. Allow notifications. In Settings, Notifications, ASB Approver, check **Time Sensitive Notifications** is on.
4. In the app's Settings, **Approval prompts** lists this iPhone. Trigger a request from an agent: the prompt
   arrives, and the broker's audit log shows `apns_delivered` for it.
5. Once it has been reliable for a while, revoke the old Home Screen web app's push subscription on the broker's
   Settings page.

## Manual checks

- Lock the iPhone, send a request: its main button and Deny are sent at once, with no unlock and no Face ID.
- A high-risk request: the main button is **Allow for 30 min** (up to high), as on any other; a root command or an unrated request gets Approve (once).
- A Focus (Sleep) on: the prompt still shows (Time Sensitive).
- Tailscale off, away from Wi-Fi: the prompt arrives; Approve posts "Not sent"; the app shows Can't reach the broker.
- A slow network (Settings, Developer, Network Link Conditioner, "Very Bad Network" or "High Latency DNS"): tap a
  prompt. Its screen says **Loading request…** (with what the notification said), after a few seconds that the broker
  is slow, then shows the request. "Expired or already handled" shows only once the broker's list has come back
  without it; a fetch that times out says so, with **Try again**. Back on screen, the list's header says
  **Refreshing…** while it fetches.
- Decide on the dashboard: the iPhone's notification disappears.
- Long-press a prompt: a spinner, then the whole request and its buttons (the main one, Deny, More options). Tap the
  main one: it says Approved and the notification goes; the dashboard shows the decision from `iphone:<name>` (or
  `ipad:<name>`).
- A remote command: the expanded view shows the command and offers Allow for 30 min (or Approve), Deny and More
  options. A root command shows "Run this command as root on ...? Approving answers yes." and offers Approve, Deny
  and More options. A credential request offers Open to enter value, with a line saying a value has to be typed.
- YOLO mode on (the approval site's Settings): the list says so first, with **Turn YOLO mode off**.
- Decide a request elsewhere, then long-press its (still delivered) notification: "Already approved" (or denied,
  expired) and no buttons. Tailscale off: "Can't reach the broker" and the banner's buttons.
- Tap the expanded notification's text: the app opens on the request.
- With an iPhone and an iPad both signed in: a request reaches both; decide on one and the other's notification
  disappears. Settings on each lists both, marking "This iPhone" or "This iPad".
