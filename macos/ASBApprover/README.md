# ASBApprover

A macOS menu bar app (macOS 14 or later) that shows the broker's pending requests, posts a banner when
one needs you, and lets you approve or deny. It talks to the broker's approver API (`approver_api`,
see `docs/reference.md`, "Approver app API") and signs you in through your OpenID Connect provider.
The networking, sign-in and long-poll code is the `ASBApproverKit` package next to it.

**Anything running as you on this Mac can use this app to approve requests. Don't run agents on a
Mac where you approve.**

## Build locally

You need Xcode 15 or later and [XcodeGen](https://github.com/yonaskolb/XcodeGen). The Xcode project
is generated, not checked in.

    brew install xcodegen
    xcodegen --spec macos/ASBApprover/project.yml
    open macos/ASBApprover/ASBApprover.xcodeproj          # or build from the command line:
    xcodebuild -project macos/ASBApprover/ASBApprover.xcodeproj -scheme ASBApprover \
      -configuration Release -derivedDataPath macos/ASBApprover/build build

The app lands in `macos/ASBApprover/build/Build/Products/Release/ASBApprover.app`. Local builds are
signed ad hoc ("Sign to Run Locally"). The team and bundle id are in `macos/Signing.xcconfig`, shared with the
iPhone app (`ASB_TEAM_ID`, `ASB_BUNDLE_ID`). To sign with your own, set them in `macos/Signing.local.xcconfig`
(gitignored) or per build:

    xcodebuild ... ASB_BUNDLE_ID=com.example.asb-approver DEVELOPMENT_TEAM=ABCDE12345

CI (`.github/workflows/macos.yml`, job `app`) builds the same way, signs with Developer ID and
notarizes when the `MACOS_SIGNING_CERT`, `MACOS_SIGNING_CERT_PASSWORD`, `MACOS_NOTARY_KEY`,
`MACOS_NOTARY_KEY_ID` and `MACOS_NOTARY_ISSUER` secrets are set, and uploads
`ASBApprover-macos.zip` as an artifact (and to the release on `v*` tags). A build without the
signing secrets is ad-hoc signed only: after downloading it, remove the quarantine flag
(`xattr -dr com.apple.quarantine ASBApprover.app`) or Gatekeeper refuses to open it.
Before uploading, CI unpacks the zip and runs `tools/check_app_bundle.py` on the app, which fails the build
unless it carries its icons: `CFBundleIconFile`/`CFBundleIconName`, `AppIcon.icns`, and `Assets.car` with
`AppIcon` and the `MenuBarIcon` template image.

## Configure the broker

1. At your identity provider, create a **public** OAuth2/OIDC client (no secret) for the app:
   authorization code with PKCE, redirect URI `asb-approver://callback`, JWT access tokens, and
   refresh tokens (`offline_access`). Limit it to you (and, optionally, a group).
2. Add `approver_api` to the broker config and restart it:

       "allowed_user": "you",
       "approver_api": {
         "issuer": "https://idp.example.com/application/o/asb-approver/",
         "client_id": "<client id>",
         "api_url": "https://asb-api.example.com"
       }

   `api_url` is the client URL agents use (in `~/.config/secret-broker/client.json` on an agent
   machine). With it you can type the approval site's address in the app, which then finds the
   client URL by itself (see [Finding the client API](#finding-the-client-api)). Without it, type
   the client URL. `docs/reference.md` lists the other optional keys (`audience`,
   `username_claim`, `required_group`, `scopes`, `actions`).
3. Check it answers: `curl https://<broker client URL>/v1/approver/config` returns the issuer and
   client id.

## Use

1. Open the app; a lock appears in the menu bar. Click it, enter the broker's address and choose
   **Sign in**. The address can be the approval site you open in a browser (for example
   `https://broker.example.com`) or the client URL agents use (for example
   `https://asb-api.example.com`). Sign in at your provider in the window that opens. With the
   approval site's address, the window first opens that site to look up the client URL (sign in
   there if your proxy asks), then the provider; the URL field then shows the client URL.
2. Allow notifications when macOS asks.
3. Optional: tick **Start at login** (in the popover, or right-click the menu bar icon; that menu also has
   **Open broker**, **Check for Updates…** and **Quit**).

**Open broker** opens the broker's web page (the approval site, with every request, grant and
credential) in your browser, whether or not anything is waiting. It is in the popover's footer, under
"Nothing is waiting for you", and first in the right-click menu. The app opens the address the broker
reports (`approve_base_url`, served as `web_url` by `/v1/approver/config`; the app asks again at each
launch), else the approval site's address you signed in with. When it knows neither (a broker older
than this, signed in at the client URL), the button is off and its tooltip says to sign in again with
the approval site's address.

**YOLO mode.** While the broker's [YOLO mode](../../docs/reference.md#yolo-mode-approve-everything-for-a-while)
is on (almost every request approved without asking, for up to 8 hours), the menu bar item says YOLO, the
popover shows a red "YOLO mode is ON until HH:MM" bar with **Turn YOLO mode off**, and the right-click
menu starts with the same line and **Turn YOLO mode off**. The app can only turn it off; it is turned on
on the approval site.

The broker URL and the provider settings are kept in the app's preferences; the tokens only in the
Keychain. The app counts as "presence" (so the web push can wait) only while its notifications
are allowed in System Settings, the screen is unlocked, you used the keyboard or mouse in the
last 2 minutes, and it is long-polling the broker. With notifications turned off it tells the broker
you are away once and stops reporting presence until they are allowed again (checked when the app
becomes active or its window opens).

### Missed approval prompts and the app's log

When a request whose banner is up leaves the list without a decision from this Mac, the banner is
replaced, not removed: **Expired: <credentials>**, **Approved elsewhere: ...** or **Denied elsewhere:
...**, quietly (no sound, no buttons). Expired ones are also listed under **Missed** at the bottom of the
popover, newest first, with the time; **Clear** empties the list (signing out does too; a session that
lapses keeps it). A "decided elsewhere" banner goes away after 10 s; an expired one stays until dismissed.

The app logs to the unified log, subsystem `io.github.rgregg.asb-approver`: the feed losing or regaining
the broker, sign-in state, each banner posted or replaced, and display acks that failed. Ids and outcomes
only, never a token. Read it in Console.app or with
`log show --last 1h --info --predicate 'subsystem == "io.github.rgregg.asb-approver"'`. The broker's side
of the same story is in its audit log (`approver_app_connected`, `approver_app_silent`) and on the
Requests page ("Approver app last seen ...").

### Approval prompts and Focus

Every banner this app posts is an approval prompt, so it is posted as **time-sensitive**: it breaks
through a Focus (Do Not Disturb, Sleep, Work, ...) that allows time-sensitive notifications.

- That needs the `com.apple.developer.usernotifications.time-sensitive` entitlement, which macOS
  accepts only from an app signed with a provisioning profile that grants it. A Developer ID release
  built with the `MACOS_PROVISION_PROFILE` secret carries it (see "Time-sensitive entitlement" below).
  Local and ad-hoc builds do not (a restricted entitlement without a profile stops the app from
  launching), so their banners are delivered at the normal level and a Focus hides them.
- With the entitlement, System Settings > Notifications > ASB Approver has a **Time Sensitive
  Notifications** switch (on by default), and each Focus has **Allow time-sensitive notifications**
  (System Settings > Focus > the Focus > Options). Both must be on. Adding ASB Approver to a Focus's
  allowed apps works too.

Presence alone never keeps the web push back for long. macOS does not tell an app whether a Focus is
on, so after posting a banner the app tells the broker (`POST /v1/approver/displayed`) whether it can
break through: `breaks_focus` when this build carries the time-sensitive entitlement (read from its
own signature) and time-sensitive delivery is on, otherwise `unknown`. Only `breaks_focus` holds the
web push, and only for `app_hold_s` (20 s by default): it is a best case, since macOS does not say
whether the current Focus allows time-sensitive banners. With `unknown` (or no answer within a few
seconds) the push is sent at once.

### Time-sensitive entitlement (once, Apple Developer account)

1. In Certificates, Identifiers & Profiles > Identifiers, open the App ID `io.github.rgregg.asb-approver`
   (create it as a macOS App ID if it is missing) and tick **Time Sensitive Notifications**. Save.
2. Profiles > **+** > Distribution > **Developer ID**, for that App ID and the Developer ID certificate
   CI signs with. Download it.
3. `base64 -i ASBApprover.provisionprofile | pbcopy` and store it as the repository secret
   `MACOS_PROVISION_PROFILE`.
4. The next build signs the app with the entitlement and embeds the profile (`sign-app.sh`, 4th
   argument), and CI starts the app once to check macOS accepts it. If the profile is ever
   regenerated (a new certificate, a changed capability), update the secret.

The broker URL must be `https://`, except for a broker on this Mac (`http://127.0.0.1`,
`http://[::1]` or `http://localhost`).

### No icon?

The app is a menu bar app (`LSUIElement`), so it never has a Dock icon. If the lock is missing from
the menu bar, check System Settings > Menu Bar, and on a notched MacBook quit a few other menu bar
apps: items that do not fit hide behind the notch.

Banners are posted by the app itself (`UNUserNotificationCenter`, no helper and no attachments), and
releases are Developer ID signed, notarized and stapled, and CI checks they carry their icons. So a
banner whose icon is a blank box means macOS is holding a stale registration for the bundle id
`io.github.rgregg.asb-approver`, usually from an older or ad-hoc build, or from a copy that ran from
Downloads (App Translocation runs it from a temporary path that later disappears). To reset it:

1. Quit ASB Approver. Delete every copy except `/Applications/ASBApprover.app`:
   `mdfind "kMDItemCFBundleIdentifier == 'io.github.rgregg.asb-approver'"` lists them (Xcode builds
   under `DerivedData` and `macos/ASBApprover/build` included).
2. Check the copy you keep: `codesign -dv /Applications/ASBApprover.app 2>&1 | grep -E 'Authority|TeamIdentifier'`
   shows a Developer ID authority, and `xattr /Applications/ASBApprover.app` shows no
   `com.apple.quarantine` (if it does, open it once from Finder so Gatekeeper clears it).
3. Unregister stale paths and register the app again:

       LSREG=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
       $LSREG -dump | grep -E '^path:.*ASBApprover\.app'      # every path LaunchServices knows
       $LSREG -u "<each path that is not /Applications/ASBApprover.app>"
       $LSREG -f -R -trusted /Applications/ASBApprover.app

4. Clear the icon caches and restart (the notification service keeps the icon it first saw until then):

       sudo rm -rf /Library/Caches/com.apple.iconservices.store
       sudo find /private/var/folders \( -name com.apple.dock.iconcache -o -name com.apple.iconservices \) -prune -exec rm -rf {} +
       sudo shutdown -r now

5. Still blank after the restart: drop the app's notification registration so it registers afresh.
   This forgets its notification permission, so the app asks again on next launch:

       DB=~/Library/Group\ Containers/group.com.apple.usernoted/db2/db
       cp "$DB" ~/usernoted-db-backup
       sqlite3 "$DB" "DELETE FROM app WHERE identifier = 'io.github.rgregg.asb-approver'"
       killall usernoted NotificationCenter

   then open the app and allow notifications.

## Updates

A release build (one downloaded from a `v*` GitHub release) updates itself with
[Sparkle](https://sparkle-project.org). Once a day it reads
`releases/latest/download/appcast.xml`, downloads a newer release in the background, installs it and
relaunches (your sign-in is kept). **Check for Updates…** in the right-click menu checks now. The
popover shows the running version. Local builds, CI builds of branches and anything versioned
`0.0.0-dev` never check.

Sparkle installs an update only if its zip is signed with the EdDSA key matching the app's
`SUPublicEDKey` and the new app has the same Developer ID team. **Anyone holding both the Sparkle private
key and the Developer ID certificate can ship you a different approver, which could approve anything.
Guard the `SPARKLE_ED_PRIVATE_KEY` secret like the signing certificate.**

### Setting up the update key (once)

1. Download the latest `Sparkle-2.x.tar.xz` from
   [Sparkle's releases](https://github.com/sparkle-project/Sparkle/releases) and unpack it.
2. Create the key pair. The private key is stored in your login Keychain, and the public key is printed:

       ./bin/generate_keys

3. Put the private key into the repository secret without it touching the screen or a file that stays:

       ./bin/generate_keys -x sparkle-private.key
       gh secret set SPARKLE_ED_PRIVATE_KEY --repo rgregg/agent-secret-broker < sparkle-private.key
       rm -P sparkle-private.key

4. Put the public key (safe to publish) in `project.yml` as `ASB_SPARKLE_PUBLIC_KEY`.

A `v*` tag's build fails unless the app is Developer ID signed and notarized, carries a public key, and
the zip was signed with `SPARKLE_ED_PRIVATE_KEY`; the release then gets `appcast.xml` next to the zip.
A fork that publishes its own builds sets its own `ASB_SPARKLE_PUBLIC_KEY` and `ASB_UPDATE_FEED_URL`.

### Finding the client API

The app talks to the client API (the URL agents use), but the address people know is usually the
approval site. **Sign in** tries the address you typed as the client API first
(`GET /v1/approver/config`). If it answers like a web page instead (a redirect to a sign-in proxy
or HTML), the app opens `<address>/approver/link?state=<random>` in the sign-in window. That page
is on the approval site, behind the same sign-in proxy and identity check as every approval page,
so only you get an answer. It sends the browser back to
`asb-approver://link?state=<same>&api_url=<approver_api.api_url>`. The app accepts that only with
the state it generated, and only an exact `https://` URL (or `http://` to this Mac) with no user
info, query or fragment. The app never follows a redirect from the broker, as on Linux. The URL must then
answer as the client API itself before the app signs in there.

Nothing on the approval site is opened up for this: no unauthenticated path, and no change at the
sign-in proxy. If the broker has no `api_url`, the page says so; type the client URL instead.

## Manual verification

Run these on a Mac against a broker with `approver_api` configured (the home-lab broker for the
author). CI only proves the app builds.

1. **Sign in.** First run shows the warning text above verbatim and the URL field; sign-in opens
   the provider in a browser window and returns to the app; the popover then lists pending requests
   (or "Nothing is waiting for you").
   Sign out and sign in again with the approval site's address: the window shows the approval site
   first, then the provider, and the URL field ends up showing the client URL.
2. **Banner approve.** From an agent, make a low-risk `asb http ...` request. A banner titled with
   the credential, subtitled "Low risk · <machine>", appears with the description first ("AI: ..." when a
   model wrote it), then the method and URL (macOS shows what fits; expand the banner for more). Its
   buttons are the quick prompt's: **Allow for 30 min** (or **Approve** where there is no quick timed
   approval), **Deny** and **More options**. Choose the main one: nothing is asked (no Touch ID or password),
   the agent gets its response and the row leaves the popover. More options opens the popover on the
   request (where Once, the timed approvals, For… and Always… are). Expanded, a row also has every choice the
   approval page has but typing a value (API level 5): a host key to remember or replace, a session's limits, a
   plan's length, a proposal's entries and their expiry; they go with Approve.
3. **Value entry.** Start an `asb request-credential ...` request. Its row shows Deny and
   **Open to enter value** (which opens the page where you type the value); its banner has Open to enter
   value, Deny and More options.
4. **Reviewed kinds.** Start an `asb exec` (or a root command, a plan, a `request-credential --ws`
   change, a rules proposal). Its banner has the main button, Deny and More options, with the review's
   text after the description, and for a root command, a high plan, a proposal or a widening WebSocket
   setup, the question ("Approving answers yes"). A long script is cut on the banner and still has
   Approve. Approve runs it once, with nothing asked; Deny denies it (the row
   leaves the popover). Quit and relaunch the app with the banner still up: its Approve opens the popover
   on the request instead of approving (the relaunched app does not know what that banner showed).
5. **Decided elsewhere.** Approve or deny a pending request from a web push notification (or the
   dashboard): it disappears from the popover within a few seconds and its banner turns into
   "Approved elsewhere: ..." (or "Denied elsewhere: ..."), with no error. Let another request expire
   unanswered: its banner turns into "Expired: ..." and it is listed under **Missed**.
6. **Presence.** With `notify_presence` configured and the Mac in use (a release with the
   time-sensitive entitlement), a new request produces the Mac banner, and the web push waits about
   20 s (`app_hold_s`); the request's history shows `notify_display_ack` with `alert: breaks_focus`
   and `outcome: holding`, then `notify_released` with `reason: app_hold`. Lock the screen (Ctrl-Cmd-Q), make another request, and the web push
   arrives within a few seconds.
7. **Focus.** Turn on Do Not Disturb (or Sleep) and make a request: the banner still appears,
   marked Time Sensitive. Turn off **Time Sensitive Notifications** for ASB Approver and make
   another: no banner, and the web push arrives within a few seconds (history: `alert: unknown`,
   `notify_released` `reason: no_device_can_alert`).
8. **Plain text.** Make a request whose summary or URL contains Markdown, for example
   `**bold** [link](https://example.com)`: the popover shows the asterisks and brackets literally,
   with no link.

Also worth a look: "Always…" asks for confirmation first; "For…" lists the offered durations;
stopping the broker shows "Can't reach the broker. Retrying…" and the list recovers when it
returns; revoking the app's session at the provider shows "Sign in again". With nothing waiting,
**Open broker** (under "Nothing is waiting for you", in the footer and in the right-click menu)
opens the approval site in the browser, not the client URL.
