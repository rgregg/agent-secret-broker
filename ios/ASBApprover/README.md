# ASB Approver for iPhone

An iPhone app (iOS 17 or later) that gets the broker's approval prompts through Apple's push service (APNs), lets you
approve or deny them from the notification, and shows the pending list with the approval card's choices (how long,
what it covers). It signs in with the same OpenID Connect client as the Mac app and shares its code
(`macos/ASBApproverKit`). The design, and why it replaces the Home Screen web app, is in
`docs/proposals/ios-approver.md`.

**Anyone who can unlock this iPhone can approve your agents' requests from it.**

## How it works

- The broker's `apns` notify transport pushes each prompt straight to Apple: title and credential names only, as
  time-sensitive (it gets through Focus). The buttons are the Mac banner's: Approve and Deny where the prompt allows
  them, Review… or Open to enter value otherwise.
- Approve from a notification needs the iPhone unlocked. A high-risk prompt's Approve (or every Approve, under the
  **Every approval** setting) opens the app and asks for Face ID or the passcode first. Deny never asks.
- The app's Notification Service Extension posts a delivery receipt for each prompt, so the broker's audit shows
  `apns_delivered`, or `apns_unconfirmed` when none came (it then sends the prompt once more).
- Decisions, the list and its details go to the broker's client API with your OIDC token, like the Mac app.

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

CI (`.github/workflows/macos.yml`, job `ios`) runs the Kit's tests and the app's unit tests on an iOS simulator and
builds the app for a device without signing.

Bundle ids are build settings: `ASB_IOS_BUNDLE_ID` (default `io.github.rgregg.asb-approver.ios`; the extension is
`$(ASB_IOS_BUNDLE_ID).receipt`) and `ASB_APP_GROUP` (default `group.io.github.rgregg.asb-approver`).

## Apple developer portal (once)

At <https://developer.apple.com/account>, **Certificates, Identifiers & Profiles**. About 20 minutes.

1. **Team ID.** Membership details shows it (10 characters). It goes in the broker config as `team_id`.
2. **App group.** Identifiers, **+**, **App Groups**, Continue. Description `ASB Approver`, identifier
   `group.io.github.rgregg.asb-approver`. Register.
3. **App ID for the app.** Identifiers, **+**, **App IDs**, type **App**. Description `ASB Approver iOS`, Bundle ID
   **Explicit** `io.github.rgregg.asb-approver.ios`. Under Capabilities tick:
   - **Push Notifications**,
   - **Time Sensitive Notifications**,
   - **App Groups**.

   Continue, Register. Then open it again, **App Groups**, **Configure**, tick `group.io.github.rgregg.asb-approver`,
   Continue, Save.
4. **App ID for the extension.** Identifiers, **+**, **App IDs**, **App**. Description `ASB Approver receipt`,
   Bundle ID **Explicit** `io.github.rgregg.asb-approver.ios.receipt`, capability **App Groups** only (configure it
   with the same group). Register.
5. **APNs key.** Keys, **+**. Name `ASB APNs`, tick **Apple Push Notification service (APNs)**, **Configure**:
   environment **Sandbox & Production**, key restriction **Team Scoped (All Topics)**. Save, Continue, Register.
   **Download** the `.p8` file: Apple lets you download it only once. Note the **Key ID** (10 characters).
6. **The iPhone** (only for an install from Xcode): Devices, **+**, its UDID (Finder shows it when the iPhone is
   connected: click the line under its name until it shows the UDID).

Xcode's automatic signing makes the provisioning profiles: in Xcode, Settings, Accounts, add your Apple ID; then in
the project, each target's **Signing & Capabilities**, pick your team.

### Put the key on the broker

Copy the `.p8` next to the broker's other secrets (on VM 122, `/opt/stacks/secret-broker/secrets/apns-key.p8`,
mode 0600, readable by the broker's user) and add a transport beside `webpush`; `key_file` is the path the broker
sees, inside its container:

    "notify": [
      {"type": "webpush"},
      {"type": "apns", "team_id": "ABCDE12345", "key_id": "KEY1234567",
       "key_file": "/run/secrets/apns-key.p8", "topic": "io.github.rgregg.asb-approver.ios"}
    ]

`approver_api` must be configured (the app registers and decides through it). Restart the broker;
`GET /v1/approver/config` now includes `apns_topic`.

## Install

**From Xcode (first):** connect the iPhone, pick it as the run destination, select your team on both targets, Run.
A development build uses the APNs sandbox and lasts a year; the app tells the broker which service its token
belongs to.

**TestFlight (later):** App Store Connect, Apps, **+**, New App: iOS, name `ASB Approver` (any free name), bundle id
`io.github.rgregg.asb-approver.ios`, SKU `asb-approver-ios`, access Full. Then Product, Archive in Xcode, Distribute
App, TestFlight Internal Only. Internal testers need no review; builds expire after 90 days. A CI upload needs an App
Store Connect API key with the **App Manager** role (not built yet).

## First run

1. Tailscale on (VPN On Demand), or be on the home network.
2. Open the app, type the approval site's address (`https://broker.dibbleapps.com`) or the client URL, sign in.
3. Allow notifications. In Settings, Notifications, ASB Approver, check **Time Sensitive Notifications** is on.
4. In the app's Settings, **Approval prompts** lists this iPhone. Trigger a request from an agent: the prompt
   arrives, and the broker's audit log shows `apns_delivered` for it.
5. Once it has been reliable for a while, revoke the old Home Screen web app's push subscription on the broker's
   Settings page.

## Manual checks

- Lock the iPhone, send a low-risk request: Approve asks for Face ID before it is sent.
- A high-risk request: Approve… opens the app and asks for Face ID; cancelling sends nothing.
- A Focus (Sleep) on: the prompt still shows (Time Sensitive).
- Tailscale off, away from Wi-Fi: the prompt arrives; Approve posts "Not sent"; the app shows Can't reach the broker.
- Decide on the dashboard: the iPhone's notification disappears.
