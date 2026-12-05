# ASB Approver for Linux

A tray app for GNOME on Ubuntu 24.04 or later that does what the macOS app does
([macos/ASBApprover](../../macos/ASBApprover/README.md)):
- it shows the broker's pending requests;
- it posts a notification with **Approve** and **Deny** when one needs you;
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
After that, new releases arrive through Software Updater or `sudo apt upgrade` like any other package. Then
configure the broker below, open **ASB Approver** from the app grid and sign in.

## Configure the broker

Use the same steps as for the Mac app ([macos/ASBApprover/README.md](../../macos/ASBApprover/README.md#configure-the-broker)).
The identity-provider client is a public client with redirect URI `asb-approver://callback`, JWT access tokens and
refresh tokens, plus the `approver_api` block in the broker config. If the Mac app already works, the Linux app
needs nothing new.

## Use

1. Open **ASB Approver**. Enter the broker's client URL, the one agents use (for example
   `https://broker.example:8800`), and choose **Sign in**. Your web browser opens at the provider. After you sign in,
   the browser hands `asb-approver://callback` back to the app (it may ask first). The window then lists pending
   requests, or says "Nothing is waiting for you".
2. Optional: tick **Start at login**, in the window or in the tray menu. It writes
   `~/.config/autostart/io.github.rgregg.asb-approver.desktop`, which starts the app in the tray without its
   window.

Closing the window keeps the app running. **Quit** is in the window and in the tray menu.

Where things are kept:
- the broker URL and provider settings: `~/.config/asb-approver/settings.json`;
- the tokens: only the keyring, in one Secret Service item labelled "ASB Approver sign-in";
- without a working keyring, sign-in is refused, and the tokens are never written to a file.

The broker URL must be `https://`, except for a broker on this computer (`http://127.0.0.1`, `http://[::1]` or
`http://localhost`).

### Tray icon

The icon is a StatusNotifierItem. Ubuntu shows these through the **Ubuntu AppIndicators** extension, which is on by
default (Extensions app, or `gnome-extensions enable ubuntu-appindicators@ubuntu.com`). On GNOME without the
extension:
- there is no icon, and the window says so;
- notifications still carry the buttons;
- clicking a notification or the app-grid launcher opens the window.

### Notifications

Banners come from the app itself (GNotification), so GNOME lists **ASB Approver** under Settings > Notifications.
The title is "Secret request [RISK]" and the body is "<credentials> from <client>". A banner has at most Approve
and Deny, from the request's `banner_actions`. The window shows exactly the request's `actions`. A banner button
works even after the app was quit, because GNOME starts it over D-Bus. The action is held until the first page of
requests arrives and is checked against it.

### Presence

The app counts as "presence" (so the phone push can wait) only while all of these hold:
- its notifications are on and shown as banners (Settings > Notifications > ASB Approver);
- **Do Not Disturb** is off;
- the screen is not locked;
- you used the keyboard or mouse in the last 2 minutes (Mutter's idle monitor, which works on Wayland).

Unlike macOS, GNOME lets the app see Do Not Disturb, so turning it on sends the push to your phone at once. Outside
GNOME, or when any of these can't be read, the app reports you as away. It also stops polling around suspend and
resumes on wake.

## Updates

Each `v*` release attaches `asb-approver_<version>_amd64.deb` and `_arm64.deb`, plus a signed apt index
(`Packages`, `Release`, `InRelease`, `Release.gpg`) and its public key (`asb-approver-archive-keyring.asc`). So
`https://github.com/rgregg/agent-secret-broker/releases/latest/download/` is always an apt repository holding the
newest release. apt checks every update against the key you installed once. Once a day, **Check for updates** (in
the window and the tray) asks GitHub whether a newer release exists. If one does, the app posts a notification once
and points you at Software Updater. It never installs anything itself. Development builds (`0.0.0-dev`) never
check.

For a few minutes while a release is being published, the latest release may not have its `InRelease` yet, and
`apt update` reports an error for this source until it does.

**Anyone holding the apt signing key can ship you a different approver, which could approve anything. Guard the
`APT_SIGNING_KEY` secret like the macOS signing certificate.**

### Setting up the signing key (once)

A `v*` tag's Linux build fails without it. On any machine with GnuPG:

    export GNUPGHOME="$(mktemp -d)"
    gpg --batch --passphrase '' --quick-gen-key "ASB Approver apt repository" ed25519 sign never
    gpg --batch --armor --export-secret-keys | gh secret set APT_SIGNING_KEY --repo rgregg/agent-secret-broker
    gpg --fingerprint                  # note the fingerprint: users compare it when they add the repository
    gpg --batch --armor --export-secret-keys > asb-approver-apt-private.asc   # back this up (password manager)
    rm -rf "$GNUPGHOME"

Then delete `asb-approver-apt-private.asc` once it is backed up. CI imports the key into a temporary keyring,
signs, and publishes only the public half. If the key is ever replaced, every installed computer has to import the
new public key once.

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
checks it: the files are there, the dependencies are computed, and the desktop file and metainfo validate. On `v*`
tags it signs the apt index (`tools/make_apt_repo.sh`) and attaches everything to the release.

## Manual verification

Run these on Ubuntu 24.04 or later, GNOME, Wayland, against a broker with `approver_api` configured. CI only proves
the app builds and its logic passes its tests.

1. **Sign in.** First run shows the warning above and the URL field. Sign-in opens the browser, which hands back
   to the app. The window then lists pending requests, and the tray icon appears.
2. **Banner approve.** From an agent, make a low-risk `asb http ...` request. A notification "Secret request
   [LOW]" / "<credential> from <client>" appears with Approve and Deny. Approve it: the agent gets its response
   and the row leaves the window.
3. **Banner after quit.** With a request's notification still on screen (or in the notification list), quit the
   app from the tray and press Deny on the notification. GNOME starts the app, and the request is denied once the
   first page arrives.
4. **Browser-only mode.** Start an `asb request-credential ...` request. Its row shows only Deny and "Open in
   browser", and its banner has at most Deny.
5. **Decided elsewhere.** Approve or deny a pending request on the phone or the dashboard. It disappears from
   the window within a few seconds and its notification is withdrawn, with no error.
6. **Presence.** With `notify_presence` configured and the computer in use, a new request produces the desktop
   notification and no phone push until the presence fallback. Then try each of these and make another request:
   lock the screen (Super+L), turn on Do Not Disturb, or turn the app's notifications off. Each time the phone
   push arrives at once.
7. **Plain text.** A request whose summary contains Markdown (`**bold** [link](https://example.com)`) shows the
   asterisks and brackets literally.
8. **Start at login.** Tick it and log out and in: the tray icon is back, with no window.
9. **Updates.** On a release build, **Check for updates** says it is up to date, or names the newer version.

Also worth a look:
- "Always…" asks for confirmation first, and "For…" lists the offered durations.
- Stopping the broker shows "Can't reach the broker. Retrying…", and the list recovers when it returns.
- Revoking the app's session at the provider shows "Sign in again".
- Turning the AppIndicators extension off shows the no-tray note in the window.
