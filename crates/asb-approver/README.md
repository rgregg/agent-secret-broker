# ASB Approver for Linux

A tray app for GNOME on Ubuntu 24.04 or later that does what the macOS app does
([macos/ASBApprover](../../macos/ASBApprover/README.md)):
- it shows the broker's pending requests;
- it posts a notification with the broker's quick prompt when one needs you: **Allow for 30 min** (or **Approve**,
  or **Open to enter value**), **Deny** and **More options**;
- it lets you decide in its window, including **For…**, **Always…** and **Open in browser**.

It talks to the broker's approver API (`approver_api`, see `docs/reference.md`, "Approver app API") and signs you
in through your OpenID Connect provider. The same identity-provider client serves both apps.

**Anything running as you on this computer can use this app to approve requests, and can read its sign-in token
from your keyring (the Secret Service has no per-app access control). Don't run agents on a computer where you
approve.** The sign-in screen says the same.

The code is two crates:
- `asb-approver-core` is the logic, with no GTK. It holds the API client, OIDC with PKCE and refresh, the long-poll
  feed, presence beats and the app state's rules, ported from `ASBApproverKit` and the Mac `AppModel`, with their tests.
- `asb-approver` is the GTK 4 and libadwaita app around it: window, tray, notifications, keyring and GNOME signals.

## Install

Add the app's apt repository once ([docs/install.md](../../docs/install.md#5-asb-approver-for-linux-optional)).
Its signing key is ed25519 "ASB Approver apt repository", fingerprint
`824DB81B5C318063C36D3D6E589D4E4EA9364444` (`824D B81B 5C31 8063 C36D  3D6E 589D 4E4E A936 4444`); the public key is
[packaging/asb-approver-archive-keyring.asc](packaging/asb-approver-archive-keyring.asc).
After that, new releases arrive through Software Updater or `sudo apt upgrade` like any other package. Then
configure the broker below, open **ASB Approver** from the app grid and sign in.

## Configure the broker

Use the same steps as for the Mac app ([macos/ASBApprover/README.md](../../macos/ASBApprover/README.md#configure-the-broker)).
The identity-provider client is a public client with redirect URI `asb-approver://callback`, JWT access tokens and
refresh tokens, plus the `approver_api` block in the broker config. If the Mac app already works, the Linux app
needs nothing new.

## Use

1. Open **ASB Approver**. Enter the broker's address and choose **Sign in**. The address can be the approval site
   you open in a browser (for example `https://broker.example.com`) or the client URL agents use (for example
   `https://asb-api.example.com`). Your web browser opens at the provider. After you sign in, the browser hands
   `asb-approver://callback` back to the app (it may ask first). The window then lists pending requests, or says
   "Nothing is waiting for you". With the approval site's address, the browser first opens that site to look up
   the client URL (see [Finding the client API](#finding-the-client-api)); the URL field then shows it.
2. Optional: tick **Start at login**, in the window or in the tray menu. It writes
   `~/.config/autostart/io.github.rgregg.asb-approver.desktop`, which starts the app in the tray without its
   window.

Closing the window keeps the app running. **Quit** is in the window and in the tray menu.

**Open broker** opens the broker's web page (the approval site, with every request, grant and credential) in your
browser, whether or not anything is waiting. It is in the window's footer, under "Nothing is waiting for you", and
in the tray menu. The app opens the address the broker reports (`approve_base_url`, served as `web_url` by
`/v1/approver/config`; the app asks again at each start), else the approval site's address you signed in with. When
it knows neither (a broker older than this, signed in at the client URL), the button is off and says to sign in
again with the approval site's address, and the tray menu leaves the item out.

**YOLO mode.** While the broker's [YOLO mode](../../docs/reference.md#yolo-mode-approve-everything-for-a-while) is on
(almost every request approved without asking, for up to 8 hours), a red banner at the top of the window says "YOLO mode
is ON until HH:MM" with **Turn YOLO mode off**, and the tray menu shows the same line with **Turn YOLO Mode Off**
(the tray icon asks for attention). The app can only turn it off; it is turned on on the approval site.

Where things are kept:
- the broker URL and provider settings: `~/.config/asb-approver/settings.json`;
- the tokens: only the keyring, in one Secret Service item labelled "ASB Approver sign-in";
- without a working keyring, sign-in is refused, and the tokens are never written to a file.

The broker URL must be `https://`, except for a broker on this computer (`http://127.0.0.1`, `http://[::1]` or
`http://localhost`). A user name or password in it is refused; a query or fragment (an address pasted from the
browser) is dropped. The app never follows a redirect from the broker (the Mac app doesn't either).

### Finding the client API

The app talks to the client API (the URL agents use), but the address people know is usually the approval site.
**Sign in** tries the address you typed as the client API first (`GET /v1/approver/config`). If it answers like a
web page instead (a redirect to a sign-in proxy, or HTML), the app opens `<address>/approver/link?state=<random>`
in your browser. That page is on the approval site, behind the same sign-in proxy and identity check as every
approval page, so only you get an answer. It sends the browser back to
`asb-approver://link?state=<same>&api_url=<approver_api.api_url>`. The app accepts that only with the state it
generated, and only an `https://` URL (or `http://` to this computer). The URL must then answer as the client API
itself, and the app signs in there as usual. Nothing on the approval site is opened up for this.

For it to work, the broker config needs `approver_api.api_url` (the client URL agents use; see the Mac app's
[Configure the broker](../../macos/ASBApprover/README.md#configure-the-broker)). Without it the page says so, and
you type the client URL instead.

### Tray icon

The icon is a StatusNotifierItem. Ubuntu shows these through the **Ubuntu AppIndicators** extension, which is on by
default (Extensions app, or `gnome-extensions enable ubuntu-appindicators@ubuntu.com`). On GNOME without the
extension:
- there is no icon, and the window says so;
- notifications still carry the buttons;
- clicking a notification or the app-grid launcher opens the window.

Clicking the icon:
- **GNOME (Ubuntu):** a click opens the menu, whose first item is **Open ASB Approver**. A double click opens the
  window directly. The AppIndicators extension always shows the menu on a single left click when the icon has one
  (it ignores the icon's "not a menu" flag), so a single click can't open the window there. The Mac app's
  one-click popover has no equivalent on GNOME.
- **KDE Plasma:** a left click opens the window and a right click opens the menu.

The window comes to the front and takes focus on Wayland too: the tray host hands the app an activation token
with each click, and the app passes it to GTK.

### Notifications

Banners come from the app itself (GNotification), so GNOME lists **ASB Approver** under Settings > Notifications.
The title is the credential and the body is "<Risk> risk · <machine>" then what the agent is trying to do ("AI: "
first when a model wrote it); from a broker without the approval prompt fields, "Secret request [RISK]" /
"<credentials> from <client>". The buttons are the broker's quick prompt (`quick`, approver API level 4), the same
in every quick place (the iPhone's banner, the Mac's banner, this one):
- the main button: **Allow for 30 min** (your last duration; requests like this up to this one's rating) where a timed
  approval may be a one-tap choice, else **Approve** (a root command, an unrated request, a reviewed kind; a request rated high is treated as any other), or
  **Open to enter value** for a credential whose value you type, which opens that page in the browser;
- **Deny**, unless the broker's banner policy turned it off (`approver_api.actions`);
- **More options**, which opens the window on the request: every choice the broker offers and all of the request.

Nothing asks for a password or any other check before an approval. How long a request is never takes the main button
away: the banner shows the four facts (credential, machine, risk, what the agent is trying to do). For a kind that
used to need the approval page (a root or remote command, a held WebSocket message, a proposal, a plan, a WebSocket
setup change), the main button answers the broker's review: it is sent with the review's digest, and when the review
asks a question (a root command, a changed host key, all of a proposal, a high plan) that question is the first
line of the banner, the tap being its yes. If the request or its review changed since the banner was posted, the
press opens the window instead. The window shows exactly the request's `actions`, with **Allow for N min** as the
main button and **Once** beside it; a request with a review shows **Review…**, which expands the exact text the
approval page shows, then its Approve button (for example **Run as root**), asking the review's question first.
**For…** and **Always…** offer the two kinds (up to this rating, everything with the credential), in the broker's
words and with its questions.

The page's other choices are in the expanded row too (approver API level 5, the broker's `choices`), under
**Choices (these go with Approve)**: remember or replace a host key on a remote command, shorten a WebSocket
session's time and call limits, approve a plan for less time, pick some of a proposal's entries and shorten their
expiry. They start at the page's most literal choice, go with Approve only (never with Deny or a timed grant) and
are checked again by the broker. Approve takes the picks' title ("Apply 2 of 3", the host-key option's words) and is
off while nothing can be approved (no entry picked); replacing a key or picking only some entries asks the broker's
question in place of the review's. Only typing a value still needs the approval page.

A banner button
works even after the app was quit, because GNOME starts it over D-Bus. The action is held until the first page of
requests arrives and is checked against it.
### Missed approval prompts and the app's log

When a request whose notification is up leaves the list without a decision from this app, the notification is
replaced, not withdrawn: **Expired: <credentials>**, **Approved elsewhere: ...** or **Denied elsewhere: ...**, at
normal priority and without buttons. Expired ones are also listed under **Missed** at the bottom of the window,
newest first, with the time; **Clear** empties the list (signing out does too; a session that
lapses keeps it). A "decided elsewhere" notification goes away after 10 s; an expired one stays until dismissed.

The app keeps a log in `~/.local/state/asb-approver/approver.log` (`$XDG_STATE_HOME/asb-approver/` when set): the
feed losing or regaining the broker, sign-in state, each notification posted or replaced, and display acks that
failed. Ids and outcomes only, never a token; the file is 0600 in a 0700 directory. It is capped at 512 KB; the previous file is `approver.log.1`. The
broker's side of the same story is in its audit log (`approver_app_connected`, `approver_app_silent`) and on the
Requests page ("Approver app last seen ...").

### Approval prompts and Do Not Disturb

An approval prompt is someone waiting on you, so its banner is posted at critical urgency (GNotification priority
`urgent`). GNOME Shell shows critical banners even with **Do Not Disturb** on. Turning the app's own notifications
off in Settings still hides them.

### Presence

The app counts as "presence" (so the push can wait) only while all of these hold:
- its notifications are on and shown as banners (Settings > Notifications > ASB Approver);
- **Do Not Disturb** is off;
- the screen is not locked;
- you used the keyboard or mouse in the last 2 minutes (Mutter's idle monitor, which works on Wayland);
- it is long-polling the broker (its polls name this computer with `device=`).

Unlike macOS, GNOME lets the app see Do Not Disturb, so turning it on sends every push at once. Outside
GNOME, or when any of these can't be read, the app reports you as away. It also stops polling around suspend and
resumes on wake.

Presence alone holds the push for at most a few seconds (`notify_presence.ack_s`). After posting a banner the
app tells the broker it did (`POST /v1/approver/displayed`), and only that, with the banner visible (`shown`: GNOME,
Do Not Disturb off, this app's banners on), keeps the push back. With Do Not Disturb on the ack says `silenced`
(the banner still shows, but the app errs toward sending the push), and outside GNOME the app can't tell, so in
both cases the push goes out within those few seconds. Critical banners stay on screen until dismissed; the app
withdraws them when the request is settled.

## Updates

Each `v*` release attaches `asb-approver_<version>_amd64.deb` and `_arm64.deb`, plus a signed apt index
(`Packages`, `Release`, `InRelease`, `Release.gpg`) and the public key (`asb-approver-archive-keyring.asc`). So
`https://github.com/rgregg/agent-secret-broker/releases/latest/download/` is always an apt repository holding the
newest release. apt checks every update against the key you installed once. Once a day, **Check for updates** (in
the window and the tray) asks GitHub whether a newer release exists. If one does, the app posts a notification once
and points you at Software Updater. It never installs anything itself. Development builds (`0.0.0-dev`) never
check.

A release is published in one step. The ci workflow's `release` job waits for the macos and linux workflows,
uploads everything to a draft, downloads the apt files back and checks them (`tools/check_apt_repo.sh`), and only
then makes it the latest release. So `latest/download/` never serves a half-uploaded repository. If the Linux (or
Mac) build fails on a tag, nothing is published and the previous release stays the latest. Re-run that workflow's
failed jobs, then re-run the ci workflow's `release` job. Or fix the problem and push a new tag.

**Anyone holding the apt signing key can ship you a different approver, which could approve anything. Guard the
`APT_SIGNING_KEY` secret like the macOS signing certificate.** It lives in the `apt-release` GitHub environment,
which only `v*` tags can use, so no branch's workflow can read it. Signing also refuses any key whose fingerprint is
not the pinned `824DB81B5C318063C36D3D6E589D4E4EA9364444` (`APT_KEY_FINGERPRINT` in `.github/workflows/linux.yml`
and `ci.yml`), and the public key published with each release is the copy in this repository, not one exported
from the secret.

### Setting up the signing key (once)

The key already exists (fingerprint above). Its secret goes in a GitHub environment, not a repository secret:

1. Settings > Environments > **New environment**, named `apt-release`.
2. Deployment branches and tags: **Selected branches and tags**, add a rule of type **Tag** with pattern `v*`
   (and no branch rules). Required reviewers are optional; with them, each release waits for approval.
3. Add the environment secret `APT_SIGNING_KEY`: the ASCII-armored private key without a passphrase, for example
   `gpg --batch --armor --export-secret-keys 824DB81B5C318063C36D3D6E589D4E4EA9364444 | gh secret set APT_SIGNING_KEY --env apt-release --repo rgregg/agent-secret-broker`.

A `v*` tag's Linux build fails without it.

To replace the key (only if it is lost or exposed): make a new one
(`gpg --batch --passphrase '' --quick-gen-key "ASB Approver apt repository" ed25519 sign never` in a temporary
`GNUPGHOME`), back it up, then in one change replace `packaging/asb-approver-archive-keyring.asc`, the fingerprint
here, in docs/install.md and in `APT_KEY_FINGERPRINT` in both workflows, and update the secret. Every installed
computer then has to import the new public key by hand, as in docs/install.md.

## Build locally

You need Rust (1.88 or later) and the GTK development packages:

    sudo apt install libgtk-4-dev libadwaita-1-dev
    cargo build --release -p asb-approver
    cargo test -p asb-approver-core

Notifications and the `asb-approver://` scheme only work for an app GNOME knows by its desktop file. So to try a
local build, install the package:

    cargo install cargo-deb
    cargo deb -p asb-approver && sudo apt install ./target/debian/asb-approver_*.deb

CI (`.github/workflows/linux.yml`) builds amd64 and arm64 on Ubuntu 24.04, runs the tests, builds the .deb and
checks it: the files are there, the dependencies are computed, and the desktop file and metainfo validate. It also
signs a repository over both .debs with a throwaway key and runs `apt update` against it. On `v*` tags it builds
without the cache and signs the real apt index (`tools/make_apt_repo.sh`), and the ci workflow publishes it.

## Manual verification

Run these on Ubuntu 24.04 or later, GNOME, Wayland, against a broker with `approver_api` configured. CI only proves
the app builds and its logic passes its tests.

1. **Sign in.** First run shows the warning above and the URL field. Sign-in opens the browser, which hands back
   to the app. The window then lists pending requests, and the tray icon appears. Sign out and sign in again with
   the approval site's address: the browser opens the approval site, then the provider, and the URL field ends up
   showing the client URL.
2. **Banner approve.** From an agent, make a low-risk `asb http ...` request. A notification titled with the
   credential, "Low risk · <machine>" and the description appears with **Allow 30 min** (your last duration) and
   Deny (Approve and Deny against a broker without timed approvals). Allow it: the agent gets its response, the row
   leaves the window, and the next request like it goes through without asking for 30 minutes.
3. **Banner after quit.** With a request's notification still on screen (or in the notification list), quit the
   app from the tray and press Deny on the notification. GNOME starts the app, and the request is denied once the
   first page arrives.
4. **Browser-only mode.** Start an `asb request-credential ...` request. Its row shows only Deny and "Open in
   browser", and its banner has at most Deny.
5. **Decided elsewhere.** Approve or deny a pending request from a web push notification or the dashboard. It
   disappears from the window within a few seconds and its notification turns into "Approved elsewhere: ..." (or
   "Denied elsewhere: ..."), with no error. Let another request expire unanswered: its notification turns into
   "Expired: ..." and it is listed under **Missed**.
6. **Presence.** With `notify_presence` configured and the computer in use, a new request produces the desktop
   notification and no phone push until the presence fallback; the request's history shows `notify_display_ack`
   with `outcome: holding`. Then try each of these and make another request: lock the screen (Super+L), turn on
   Do Not Disturb, or turn the app's notifications off. Each time the phone push arrives within a few seconds.
7. **Do Not Disturb.** Turn Do Not Disturb on and make a request: the banner still pops up.
8. **Plain text.** A request whose summary contains Markdown (`**bold** [link](https://example.com)`) shows the
   asterisks and brackets literally.
9. **Start at login.** Tick it and log out and in: the tray icon is back, with no window.
10. **Updates.** On a release build, **Check for updates** says it is up to date, or names the newer version.

Also worth a look:
- "Always…" asks for confirmation first, and "For…" lists the offered durations.
- Stopping the broker shows "Can't reach the broker. Retrying…", and the list recovers when it returns.
- Revoking the app's session at the provider shows "Sign in again".
- Turning the AppIndicators extension off shows the no-tray note in the window.
- With nothing waiting, **Open broker** (under "Nothing is waiting for you" and in the footer) and **Open Broker**
  in the tray menu open the approval site in the browser, not the client URL.
- Tray clicks, with the window closed and again with it open behind another window: a single click opens the menu,
  and **Open ASB Approver** brings the window to the front, focused. A double click does the same without the menu.
  No "ASB Approver is ready" notification appears instead.
