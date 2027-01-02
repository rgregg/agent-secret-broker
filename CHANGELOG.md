# Changelog

Notable changes to the broker, the `asb` CLI and the approver apps. Releases and their binaries are on the
[release page](https://github.com/rgregg/agent-secret-broker/releases).

## v0.16.1 (2027-01-01)

### Fixed

- **The sudo helper's client is no longer shown as an outdated `asb`.** `asb-root-exec` now sends its own
  `User-Agent` (`asb-root-exec/<version>`), and the broker records which program reported a client's version. The
  Clients tab shows "sudo helper 0.1.0", `asb admin clients` labels it (a new `kind` field: `asb` or `sudo_helper`),
  and a helper is never compared with the newest `asb`. The `asb` version stored when root ran `asb enroll` is
  replaced the first time the updated helper asks for approval; an older helper keeps showing it until reinstalled.

### Upgrading

- **Reinstall `asb-root-exec`** from this release's `asb-root-exec-linux-amd64.tar.gz` or `-linux-arm64.tar.gz`
  (docs/install.md) on each machine that uses `asb sudo`; the config in `/etc/secret-broker` is unchanged.
- **`asb` stays 1.4.** Only `asb admin clients` changed (it labels a sudo helper's version); install this release's
  binary where that matters. Older 1.4 binaries get no update notice.

## v0.16.0 (2027-01-01)

### Added

- **Admin read: read-only admin views for an agent** (`asb admin`). On the Clients tab, a client's
  Details dialog has an **Admin read** switch (8 hours or 7 days, memory only: it ends on restart, disable, revoke or
  remove). While it is on, that client can `GET /v1/admin/clients`, `/broker`, `/credentials` and `/failures`: client
  names, versions and last addresses, the build and configured features, credential metadata (hosts, TLS pins, SSH
  fingerprints, never a value) and daily counts of requests rejected by validation. Nothing about approvals, policy,
  risk, grants or notifications is in any view. Reads are rate limited (30 per 10 minutes), audited (`admin_read`,
  `admin_read_refused`) and listed in the client's dialog. Every client-API JSON answer now carries
  `Cache-Control: no-store`.

### Changed

- **`GET /v1/status` no longer reports `features.auto_approve_max` or `features.timed_grants`.** Both are approval
  policy, and every client can read that route: an agent must not learn which requests skip the prompt. The
  Settings page still shows the auto-approve ceiling to the human. Nothing in `asb` used either field.

### Removed

- **The Python `asb` client (`client/asb`).** The Rust `asb` is the only client now. The Python one had been
  deprecated since `asb` 1.2 (a notice on every run, and none of the features added since). No release file ever installed it: the archives,
  the Homebrew formula and the update steps in `asb version` have always been the Rust binary, the apt repository
  carries only the approver app, and the broker image never included it. The help text no longer marks anything
  "Rust asb only". For contributors: the test suite runs every CLI test against the Rust binary, so it needs a
  Rust toolchain (`ASB_CLI` names a prebuilt binary). The `rust-cli-parity` CI job is gone. What the Python
  client computed is kept as fixtures the Rust tests check (`tests/fixtures/cli/`), and the CLI's version is
  written in one place (`cli_version!` in `crates/asb-cli/src/broker.rs`).

### Upgrading

- **`asb admin` needs the `asb` from this release.** Its version is still 1.4, the same as the v0.15.1 binary, so an
  older 1.4 gets no update notice; install this release's binary (or `brew upgrade asb`) on a machine that should
  use it.
- **A machine that still runs the Python `asb`** (a copy of `client/asb`) keeps working against this broker, but
  that copy gets no fixes. Remove the old file, then install the release binary (docs/install.md) and check
  with `asb version`. If `asb` was a symlink into a git checkout, it breaks when that checkout reaches this commit.
  `client.json` and `SECRET_BROKER_URL`/`SECRET_BROKER_KEY` work unchanged. Homebrew and release-archive installs
  need nothing.

## v0.15.1 and earlier

### Added

- **`asb update NAME --pin-from HOST[:PORT]` re-pins a credential whose server certificate changed**.
  The broker reads the certificate the host presents and proposes its sha256; `--tls-fingerprint sha256:HEX
  [--host H]` proposes a given one (checked against the server), and `--tls-verify ca` drops the pin for normal
  certificate verification. Always a human decision, rated high, never auto-approved; the card shows the
  credential, each host, the old pins and the new ones. A call whose pin no longer matches now fails with
  `release failed: tls (certificate changed; new fingerprint sha256:...)`.
- **The push relay service (`relay/`), not yet deployed.** Phase 1 of the App Store plan: a container that holds
  the APNs key and forwards end-to-end encrypted pushes from brokers to the app. App Attest registration
  (challenge, attestation, assertions, refresh, unregister), handles with a push secret per broker, only `alert`
  and `clean` pushes with a fixed clear text, rate limits and per-IP blocks, a kill switch, APNs over HTTP/2 with
  the provider token shared by every instance and sealed under a relay secret, and nothing logged but route,
  status and handle. Postgres (or SQLite for one instance). One image for Cloud Run and Cloudflare Containers;
  a compose stack with a fake APNs for development. The broker and the app do not use it yet.

- **A self-hosted quick start.** `deploy/quickstart/compose.yaml` runs the broker with the encrypted local store
  behind a bundled Caddy (HTTPS from Let's Encrypt for a public name, or Caddy's own CA on a LAN; the approval
  site behind a generated password): `docker compose run --rm broker setup` once (prints the password and the
  store recovery key to your terminal only), then `docker compose up -d`. Nothing to edit; settings are a few
  `ASB_*` variables; all state in one volume. New `python -m secret_broker.quickstart` (`setup`, `start`,
  `reset-password`, `config`). See docs/quickstart.md, including HTTPS, exposure, upgrades and backups.

- **The broker image is multi-arch (linux/amd64 and linux/arm64)**, with the matching native Bitwarden CLI for
  each, and a release also publishes the tag `stable`. The image now has a built-in health check (`/healthz`) and
  creates `/data` owned by uid 65534, so a fresh named volume is writable (a bind mount keeps its own ownership).

- **OAuth sign-in for any OAuth 2.0 / OpenID Connect provider.** `asb request-credential NAME --kind oauth2`
  (with `--auth-url`/`--token-url` or `--issuer`, `--scope`, `--resource`, `--audience`) asks the human to sign in;
  on the approval page they enter the client ID and secret and sign in at the provider, and the broker's callback
  (`APPROVE_BASE_URL/oauth2/callback`) exchanges the code with PKCE (S256) and a checked state, then stores the
  credential with its refresh token and `oauth2` setting. No secret or token passes through the CLI or the agent.
  An oauth2 credential's page has **Sign in again**. The `oauth2` setting gains optional `scope`, `resource` and
  `audience` (sent with every refresh) and `auth_url`. Worked examples for X, Google and Authentik are in
  docs/reference.md.

- **New credentials from the web page can be logins or several named values.** The Credentials tab's New
  credential form now asks what the credential holds: a token (as before), a username and password
  (`NAME_USERNAME` / `NAME_PASSWORD`, a real Login item where the vault supports it), or 2 to 20 named values
  (each name its own `{{VAR}}`, stored like `asb store --keys`). The same checks as `asb store`; values are
  write-only and never shown back or logged. The list marks a credential with several values as such.

- **The Credentials pages fit narrow windows.** Below about 830 px (half a laptop screen, a phone) the list
  turns into one card per credential, with the name, its status icons and its hosts, instead of a table whose
  name column was squeezed to a letter per line; the forms, value rows and dialogs stack cleanly down to phone
  width.

- **Expanded approval notifications on iPhone and iPad.** Long-press an approval prompt (or pull it down) and it
  opens in place with the whole request, fetched fresh from the broker: kind, credential, client, machine, host,
  method and URL or the exact command, risk and time left. Its buttons are the decisions the request offers now:
  Approve, Deny, Allow N min, Allow this host 15 min / 1 hr / 4 hr on a remote command, and Always where the broker
  offers it; everything but Deny needs Face ID or the passcode on a locked device. A root command, or a review too
  long to show, opens the app instead. A request already decided or expired says so, with no buttons. Open the app
  once after updating: it moves its sign-in to the app group's Keychain item so the notification can use it. A new
  App ID, `com.ryangregg.asb-approver.ios.content` (App Groups), is needed before the next TestFlight build.

- **The iOS approver app runs on iPad.** ASB Approver is now a universal app: install it on an iPad from the same
  TestFlight build. Each iPad registers its own push token, so it gets its own prompts, notification buttons and
  cleanup; Settings lists it as "This iPad", and its decisions are audited as `ipad:<name>`. It runs in any
  orientation and in Split View, Slide Over and Stage Manager, and on a wide screen the lists and forms keep a
  readable width.

- **A timed allow for remote commands and SSH logins ("Every command here").** On an `asb exec` approval you can
  approve every later command from the same machine, with the same key, to the same server (by its verified host
  key) as the same account, for 15 minutes, 1 hour or 4 hours, whatever the command or its risk rating. On an SSH
  login (`asb ssh-agent`) to a verified server the same choice ("Every login here") covers later logins there.
  It is a new grant kind, `host`, with its own durations (`timed_grants.host_durations`, default `[15, 60, 240]`,
  at most 480 minutes; the other timed approvals stay at 60 minutes at most). It asks you to confirm first, is
  never the default, and the operator cap `timed_grants.max_risk` still applies.
  - Every command it approves is audited (`grant_used`) with the full command, or a script's hash, and History
    shows it as approved by the grant.
  - The Policies page and the Clients tab list it with its expiry; you can revoke it there. It also ends when its
    client is revoked, set to never auto-approve or taken off `exec.clients`, or when `exec.enabled`, timed grants
    or the `host` kind are turned off.
  - There is still no Always for remote commands.
  - Apps: the iPhone, Mac and Linux approver apps show it once updated (the iPhone app needs a new TestFlight
    build). Older apps ignore it and keep their other choices.

- **Revoke timed approvals from the apps.** The iPhone app, the Mac menu bar app and the Linux approver list the
  active timed approvals (what each covers, its credentials, client and when it ends) under **Timed approvals**,
  with a Revoke button (on iPhone, swipe the row). `GET /v1/approver/pending` now carries `grants`, and
  `POST /v1/approver/grants/revoke` ends one (approver API version 5). The apps need this release to show the
  list; older apps ignore it.

### Changed

- **A request rated high is treated as any other.** Its quick places' main button is **Allow for 30 min** (up to
  high, for this machine), the card and the apps' full views pick that by default, older apps get their "Allow N min"
  button, and "up to high" asks no second question (Ryan, 2026-12-31). This includes every SSH login and session.
  Root commands keep Approve once as the quick button (the root grant only under More options, never the default);
  unrated requests, scripts the broker cannot read and host-key warnings are unchanged.

- **Linux app: the broker's quick prompt (approver API level 4).** Its banner shows the broker's `quick`: **Allow
  for 30 min**, **Approve** or **Open to enter value**, then **Deny**, then **More options** (the window). A reviewed
  kind (root and remote commands, plans, proposals, held WebSocket messages) is approved from the banner with its
  review's digest, its question first in the banner; a review that changed since opens the window. The window
  offers the two kinds (up to this rating, everything with the credential), timed and Always, with the broker's
  words and questions; "critical" is no longer a risk level it knows.

- **iOS, iPad and Mac apps: every choice but typing a value (approver API level 5).** The request's full view has
  the page's other choices (`choices`): remember or replace a host key, shorten a session's limits, approve a plan
  for less time, pick a proposal's entries and shorten their expiry. They start at the page's most literal choice
  and go with Approve once; replacing a key or applying only some entries asks the broker's question first.

- **Every choice but typing a value can be made in the apps (approver API level 5).** Rows carry `choices` and
  `/decide` takes them: remember or replace a host key on a remote command, shorten a session's limits, approve a
  plan for less time, pick proposal entries and shorten their expiry. The broker checks them as for the page.
  The Linux app shows them in the expanded row (they go with Approve only, the broker's questions asked first).

- **iOS, iPad and Mac apps: the broker's quick prompt, and no biometric check on an approval.** The iPhone's
  banner and expanded card and the Mac's banner show the broker's quick prompt (`quick`, approver API level 4):
  **Allow for 30 min** (up to this request's rating) where a timed approval may be a one-tap choice, else
  **Approve**, or **Open to enter value**; then **Deny**; then **More options** (the app's full view). The apps no
  longer decide their own variants: how long a request is, or characters the card cannot show, never take the main
  button away (Ryan, 2026-12-31: the four facts are what a quick place decides on). A tap answers a review's
  question only where it is shown: the iPhone's push leaves the main button off such a review, and its expanded card
  shows the question and adds Approve. Nothing asks
  for Face ID, Touch ID or the passcode any more: not the iPhone's banner (`.authenticationRequired` is gone), not its
  expanded card, not the Mac's banner. The iPhone registers the `quick` feature and its `ASB_Q_*` categories. The
  full views offer the two kinds (up to this rating, everything on the credential), timed and Always, with the
  broker's words for what each covers and for the question asked first; "Decline" and "More details" are "Deny" and
  "More options"; "critical" is no longer a risk level the apps know. The iPhone and iPad show YOLO mode while it is
  on, with Turn YOLO mode off.

- **Every quick place shows the same buttons.** Web push, Home Assistant, Telegram and (from the next app versions)
  the iPhone, iPad, Mac and Linux banners show the same prompt, decided once by the broker: **Allow for 30 min** (up
  to this request's rating) where a timed approval may be a one-tap choice, else **Approve**, or **Open to enter
  value** for a value typed on the page; then **Deny**; then **More options** (the approval page, or the app's full
  view). Home Assistant and Telegram now get the timed button too (`ASB|grant|...`; the HA hook takes
  `"decision": "grant"`). A notification no longer shows both Allow and Approve. Kinds a notification cannot show
  in full (root commands, plans, proposals, held WebSocket messages, credential entry, remote scripts and long
  command lines, a host key to compare) now get Deny on web push, Home Assistant and Telegram, still never Approve:
  a remote command with a script or a command line over 60 characters (what the prompt shows whole) can no longer
  be approved from those. Nor can any request with a warning about which machine it is (a host key to compare,
  a machine-name mismatch, an invalid session bind, an earlier hop that does not match). The apps' quick places (from their next versions) may approve every kind, on the four
  facts. The approver API's level 4
  rows carry `quick`, and an iPhone that registers the `quick` feature gets the new `ASB_Q_*` categories. Web push's
  "Review" button is "More options" (service worker 18).

- **Lasting approvals have two kinds, for N minutes or Always.** "Up to this risk level" (every use of the
  credential by that machine rated at or below this request) and "Everything on this credential" (a second
  confirmation), whatever the method or kind of use; for remote commands and SSH logins still pinned to the host key
  and account. Always now has the same shape and is offered for remote commands, SSH logins, sessions, held
  WebSocket messages and several credentials too; it replaces the card's "Always: this host" chip. The card drops
  "This request", "Every command here" and the "Any client" choice: every lasting approval is for the requesting
  machine. A root command's timed grant is unchanged (never the default). Older grants, standing approvals, session
  rules and SSH host rules keep working until they expire or are revoked. The apps get the new choices at API level
  4 (`/pending?api=4`, `always:<kind>`, `always_grants`); today's apps keep working at level 3, where "up to this
  risk level" appears under its old id. See docs/proposals/approval-options-inventory.md section 9.

- **The approval card is always Approve, Decline and More details, on the iPhone and the Mac.** TestFlight 1801
  still hid Approve on cards that did not fit the screen. The expanded iPhone notification now shows a compact card
  (the AI summary first, then a review's question, who asks, and what is approved) and cuts what does not fit,
  saying More details shows all of it, on an iPhone or an iPad, upright or on its side, at large text sizes too. Its
  buttons are always Approve, Decline and More details (the app, on the request); the card's length, the screen and
  the text size never take Approve away. Timed and Always approvals are chosen in the app. The Mac's banner does the
  same: the card's text as its body (macOS shows what fits) and the same three buttons, and its Approve asks for
  Touch ID or the password first and is sent only if the request is still as the banner showed it. A request that
  is the app's for what it is (a value to type, a broker hold, a target the broker did not send whole, text that is
  not plain ASCII) still has no Approve on either, with a line saying why. A review's question, which approving
  answers, is never cut: on a screen with no room for it whole (an accessibility text size on a phone on its side),
  the card offers Decline and More details instead.

- **The expanded iPhone notification approves short scripts and long commands it used to send to the app.** A
  four-line `asb exec --script` showed only "a script" and "does not fit". The card's budget assumed far more
  space around it than iOS takes, and counted each "Allow this host" button as a full row. It is now measured
  against the screen the way iOS lays the notification out. When the full card does not fit, it keeps Approve and
  Deny and says which approvals (timed, Always or both) are in the app. Only text too tall even then goes to the
  app, and the card says so with its line count. A card that cannot approve shows the start of the review (the
  script itself), not just "a script". The budget counts a phone on its side (its home indicator too), caps an
  iPad's at the size of its notification sheet, grows the button rows with larger text, and counts a refusal or
  change notice the card shows.

- **The expanded iPhone notification approves every request that only needs a yes or no.** A root command, a
  remote command (its review with the warning no longer overflows: the card measures how much text fits its width
  and the screen, and shows it right under the title), a changed host key, a proposal or plan with its question, an
  `env` command line the broker sent whole, and long HTTP requests with headers and body can now be approved from
  the card. Every approval from it asks for Face ID, Touch ID or the passcode first, and nothing is approved without
  it; a review's question is shown on the card, under what is approved, and the approval answers it. The card is
  offered an approval only when all of it, with its buttons, fits the screen. What really needs the app (a value to type, a hold, an accessibility text
  size, text the card cannot show whole or exactly, headers or a body the broker cut) gets **Open in app** with a
  line saying why, instead of a missing Approve. A prompt whose banner has no button now gets the expanded view too.
  The approver feed gains `target_complete` (the target, with an http request's details, is all an approval
  covers); older apps ignore it, and this app approves a request with no review only when it is true.

- **The TestFlight workflow registers the iOS bundle IDs itself.** Before each archive it registers any missing App
  ID (app, receipt and content extensions) and turns on any missing capability through the App Store Connect API,
  so a new extension needs no visit to the developer portal. Apple's API cannot assign the App Group to an App ID;
  the export's automatic signing adds it, or says so if it cannot.

- **Approver apps: a request opened from a notification says it is loading, not that it expired.** On a slow
  network (or before Tailscale reconnects) the iPhone and iPad app showed "Decided or expired" while it was still
  fetching the request. It now shows **Loading request…** with what the notification said, says when the broker is
  slow to answer, and shows "Expired or already handled" only once the broker's list has come back without the
  request. A fetch that fails or times out says why, with **Try again**. Back on screen the list says
  **Refreshing…** while it fetches, and before the first answer it says **Loading requests…** instead of "Nothing
  is waiting for you"; the Mac app's popover does the same, and a banner clicked before its list has loaded opens
  on that request once it does.

- **The first sign-in in the iPhone and Mac approver apps connects without a second try.** The client API is
  usually a home LAN address, and the first time an app connects to its local network iOS (and macOS 15) shows
  the Local Network prompt and fails that connection at once. That connection was the sign-in's config fetch, so a
  fresh install's first sign-in always ended in "Can't reach the broker" and the second one worked. Sign-in now
  keeps trying for about 45 seconds while the prompt is answered (a Cancel button stops the wait, and the address
  can't be edited meanwhile), the prompt says why the app asks, and choosing Don't Allow says where to turn it
  back on.

- **Approval notifications you already handled elsewhere no longer pile up on the iPhone.** Approving or denying
  a request on the Mac, in Linux or on the web page, or letting it expire, already sent the iPhone a silent push to
  remove its prompt, but iOS throttles those and drops them for an app swiped away. Now every new prompt also lists
  the requests settled since, and the app removes their notifications before the new one is shown, so a new
  request is never buried under old ones. Needs a new iPhone app build (TestFlight); older builds ignore the list
  and behave as before.

- **Remote commands wait 15 minutes for your approval** (was `ttl_seconds`, 5 minutes in the example config). New
  setting `exec.ttl_s` (60-3600 seconds, default 900). `asb exec` follows the broker's deadline, so it waits as
  long. Other requests keep `ttl_seconds`; root commands keep `sudo.ttl_s`.

- **YOLO mode lasts up to 8 hours** (was 60 minutes). Settings offers 5, 15 and 30 minutes and 1, 2, 4 and 8
  hours; the broker refuses anything over 480 minutes. Its countdown shows hours (h:mm:ss) from an hour up. The
  approver apps need no update: they only show when it ends and can turn it off.

### Removed

- **The shared client key.** The broker no longer accepts one key shared by every machine. Every request must
  come from an enrolled client (`asb enroll`), which gets its own credential that you approve once and can
  disable or revoke on the Clients tab. Removed with it: the `client_key_file` and `legacy_client_key` settings,
  the `legacy` / "shared key (legacy)" pseudo-client (its Clients-tab row, its card text and its exceptions in
  timed grants, auto-approve rules, sessions, plans, sudo and remote exec), `plans.allow_legacy`,
  `features.legacy_client_key` in `GET /v1/status`, and the `legacy_denied` auth-failure reason.

### Upgrading

- **`asb` is now 1.4, and the broker expects 1.4.** `asb update --pin-from`, `--tls-fingerprint` and
  `--tls-verify ca` need the new `asb`. Once this broker is deployed, an older `asb` prints the update notice
  (at most once a day) and `asb version` says an update is available. Set `clients.min_version: "1.3"` to keep the
  old threshold.
- **`asb` 1.3 (earlier in this cycle):** `asb request-credential --kind oauth2` needs `asb` 1.3 or later; an older
  one rejects `--auth-url` and the other oauth2 flags.
- Enroll every machine before you upgrade: a machine still sending the old key gets `401 bad client key`
  (`asb` exit 3) and should run `asb enroll`.
- Old settings do not stop the broker. `client_key_file`, `legacy_client_key`, a `clients.legacy` override and
  `plans.allow_legacy` are ignored, with one `warning: ... is no longer used ...: ignored` line each at startup.
  The key file is never read. Keep `client_key_file` and its secret file until you will not roll back: an
  older build reads that file at startup and will not start without it. Then remove both.
- Old history stays readable. Audit entries and history keep the `legacy` client id they were written with; the
  request detail page labels it "the shared key, since removed", and a rule still scoped to it shows as
  "shared key (removed)", never matches, and can be revoked from the credential's Policies page.
- `clients.json` written by an older build loads unchanged; its `legacy` counters block is dropped on the next write.
- `SECRET_BROKER_KEY` still works in the CLI, as an enrolled client's key.
