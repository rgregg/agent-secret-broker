# Releasing ASB Approver on the App Store

Status: **proposed** (2026-12-29). A plan, no code. Written against `main` at 7eed565. The decisions Ryan needs to
make are in [section 10](#10-decisions-for-ryan).

The direction: every user runs their own broker. We never host a broker, a vault or a secret. We add the smallest
service that an App Store app cannot work without: a **push relay** that holds our APNs key and forwards
notifications whose content it cannot read, the way Home Assistant's companion app relays pushes for self-hosted
Home Assistant servers. An outside security audit is left out for now (section 9, "Later").

## 1. Summary

The product domain is `agentsecretbroker.com` (decided): the site, docs, support and privacy policy live there,
and the relay at `relay.agentsecretbroker.com`.


1. **Push relay.** A small open-source service (in this repo) holds the TaskTask APNs key. The app registers with
   it and gets a push handle; the broker sends each prompt to the relay, end-to-end encrypted to the device; the
   Notification Service Extension decrypts it. Apple and the relay see only "Approval request".
2. **Pairing without an identity provider.** Today the app needs your own OIDC provider and an SSO proxy. An App
   Store user needs a QR code from their broker and nothing else. OIDC stays as an option.
3. **A broker you can start in five minutes.** A Docker one-liner with the local encrypted store, and a Home
   Assistant add-on. The SSO proxy becomes optional.
4. **App Review.** A demo mode in the release build, a privacy policy and support page, privacy labels, export
   answers. No accounts, so no account deletion.
5. **Mac.** Keep the notarized download (Sparkle) as it is; a Mac App Store build is a later, optional phase.

## 2. Current state, and what changes

| Area | Today (in the repo) | For the App Store |
| --- | --- | --- |
| Who sends pushes | The broker itself: `secret_broker/apns.py` signs an ES256 JWT with the team's `.p8` (`key_file`, on VM 122 at `/opt/stacks/secret-broker/secrets/apns-key.p8`) and talks HTTP/2 to `api.push.apple.com` | Our APNs key cannot be given to every self-hoster. The broker sends to the **relay**; the relay alone holds the key. The direct `apns` transport stays for people who build the app under their own team |
| Payload | Clear JSON through Apple: title, subtitle (risk and machine), the AI description or credential names, category, and `asb` with request id, device id, receipt nonce, risk and the `gone` list | Apple and the relay see a fixed placeholder ("Approval request") and a ciphertext. The extension decrypts and sets title, subtitle, body and category |
| Device registration | App posts its APNs token to the broker (`POST /v1/approver/devices`, OIDC bearer), stored in `apns_devices.json` | App registers its APNs token with the relay (App Attest), gets a handle and a push secret, and gives the broker the handle, the secret and its public encryption key. The broker never sees the APNs token |
| Service extension | `Sources/Receipt/NotificationService.swift`: clears stale prompts (`gone`), posts the receipt, never changes the content | Also decrypts and rewrites the content; falls back to the placeholder if it cannot |
| Content extension | `Sources/Content/`: fetches the request from the broker with the app's session | Unchanged (still needs the broker reachable) |
| Sign-in / pairing | OIDC with PKCE against your own provider (`approver_api.issuer`, `client_id`); the approval site's `/approver/link` finds the client URL; the approval site needs an SSO proxy setting `identity_header` | **QR pairing**: the broker shows a one-time code; the app gets a device credential bound to a key in its Keychain. OIDC stays as an option |
| Reaching the broker | LAN, or Tailscale away from home (`docs/proposals/ios-approver.md` section 3) | Unchanged in v1: receipts, the list and decisions go to the user's broker. Docs for Tailscale and Cloudflare Tunnel; an encrypted return channel through the relay is a later option |
| iOS distribution | TestFlight internal testing (`.github/workflows/testflight.yml`), team TaskTask LLC `2J65944APQ`, bundle `com.ryangregg.asb-approver.ios` | TestFlight external beta, then the App Store |
| Demo | `Sources/App/Demo.swift`, Debug builds only (`#if DEBUG`), used for screenshots | A demo mode in the release build for reviewers and curious users |
| Mac app | Developer ID, notarized, Sparkle updates from `appcast.xml`, hardened runtime, not sandboxed; long-polls the broker (no APNs); bundle `io.github.rgregg.asb-approver` | Unchanged at first; a sandboxed Mac App Store build later |
| Broker install | Docker image `ghcr.io/rgregg/agent-secret-broker`, compose with an authentik outpost (`deploy/compose.yaml`), about 30 minutes "if you already have a vault and an SSO proxy" (`docs/setup.md`) | A one-liner quick start and a Home Assistant add-on |
| CLI | Homebrew (`brew install rgregg/tap/asb`), release tarballs; the apt repository carries only the Linux approver app | Add `asb` to the apt repository |

## 3. The push relay

### 3.1 What it does, and nothing more

The relay keeps one table: `handle -> (APNs token, environment, bundle id, hash of push secret, created, last seen,
counters)`. It has four endpoints:

| Endpoint | Called by | Does |
| --- | --- | --- |
| `POST /v1/register` | the app | Checks an App Attest assertion, stores the APNs token, returns `{handle, push_secret}`. Called again on each launch and whenever iOS gives a new token (same handle, `last_seen` updated) |
| `POST /v1/unregister` | the app | Deletes the handle (unpair, sign out, "Remove this device") |
| `POST /v1/push` | the broker | `Authorization: Bearer <push_secret>`, body `{handle, kind: "alert" or "clean", expires_at, collapse, ct}`. The relay builds the APNs request itself and answers with Apple's status |
| `GET /v1/health` | anyone | Up or not, the relay's version, the oldest broker protocol it accepts |

The relay builds the `aps` envelope itself; the broker cannot put text in the clear part. For `alert`:

    {"aps": {"alert": {"title": "Approval request", "body": "Open ASB Approver to review it"},
             "mutable-content": 1, "interruption-level": "time-sensitive", "thread-id": "asb",
             "sound": "default", "category": "ASB_ENCRYPTED"},
     "e": "<base64 ciphertext>"}

with `apns-priority: 10`, `apns-push-type: alert`, `apns-expiration` from `expires_at` (capped at one hour), and
`apns-collapse-id` from `collapse` (the broker sends an HMAC of the request tag, so it means nothing to the
relay). For `clean` (today's `content-available` cleanup push) it sends a background push carrying only `e`.

The code for the APNs side already exists: `ProviderToken` and `H2Sender` in `secret_broker/apns.py`. The relay
can reuse them (Python), or be a short Go service if that is easier to host; either way it is open source in this
repo (`relay/`), so anyone can read what it does and run their own.

### 3.2 Registration and pairing, step by step

1. The app asks iOS for an APNs token (as today).
2. The app generates an App Attest key once (`DCAppAttestService`), and calls `POST /v1/register` with the APNs
   token, environment, and an assertion over the request. The relay checks the assertion against Apple's App Attest
   root and our App ID, so only our genuine app on a real device can register. (On a Mac or the simulator, where
   App Attest is missing, see 3.4.)
3. The relay returns a random 128-bit `handle` and a random 256-bit `push_secret`, and stores only a hash of the
   secret.
4. The app generates an X25519 key pair for push encryption. The private key lives in the app group's Keychain item
   (the service extension reads it there; the content extension already shares the group's Keychain).
5. At pairing (section 5) the app sends the broker `{relay_url, handle, push_secret, enc_public_key}`. The broker
   stores this instead of the APNs token, in the same `apns_devices.json` (mode 0600), and sends the app back a
   random 256-bit pairing key `psk`, which both keep.

The relay never learns which broker a handle belongs to, except by the IP address it pushes from. The broker never
learns the device's APNs token.

### 3.3 Encryption

**HPKE** (RFC 9180), DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, in **PSK mode** with the
pairing's `psk`:

- Confidential: only the device's private key opens it.
- Authenticated: only a holder of `psk` (the broker, or the device itself) can make a ciphertext the device
  accepts. Plain base mode would let anyone who learned the public key forge prompts; PSK mode stops that, and stops
  the relay inventing content.
- The plaintext is today's payload content: `{"v": 2, "alert": {title, subtitle, body}, "category", "asb": {id, dev,
  rc, risk, gone}, "iat"}`. `info` binds it to the handle and protocol version. The extension rejects a payload
  whose `iat` is older than the request could still be pending (replay), or whose `dev` is not this device.
- Size: APNs allows 4 KB. The ciphertext is base64 inside JSON, so the plaintext gets about 2.8 KB. `GONE_MAX`
  (40 ids, about 1 KB) fits; lower it to 30 if the long description form pushes close to the limit.

iOS 17 has HPKE in CryptoKit (`HPKE.Sender`/`HPKE.Recipient`, PSK mode included), so the app adds no crypto code.
The broker has `cryptography` 50 pinned (`requirements.txt`); check whether that release has HPKE. If it does not,
use the X25519, HKDF and ChaCha20-Poly1305 primitives it has, in a short RFC 9180 implementation tested against
the RFC's published test vectors and against CryptoKit output in CI.

In the extension: decrypt, set `title`, `subtitle`, `body` and `categoryIdentifier` on the mutable content (the
real category, so the right buttons show), then clear stale prompts and post the receipt as today. Check on a
device early that a category changed by the service extension does pick that category's buttons; if not, put the
category in the clear part (it reveals only which set of buttons a prompt has) and say so in the privacy policy.

If the extension cannot decrypt (key gone after a restore from backup, a broker on an old protocol), it shows the
placeholder unchanged. Tapping it opens the app, which loads the pending list from the broker and says pairing
needs repeating if the key is missing.

### 3.4 Mac and the simulator

The Mac app long-polls the broker while it runs (it is a menu bar app, always running), so it needs no relay in
v1. If we later want APNs on the Mac (for a Mac that sleeps, or a Mac App Store build), App Attest may be missing
there; then registration falls back to a DeviceCheck token or no attestation, with tighter rate limits for
unattested handles. Development builds use the APNs sandbox; the relay serves both environments, as the broker does
today.

### 3.5 Abuse and rate limits

The threat is someone using our relay to push to phones, or to make Apple throttle our key.

- **Who can push**: only a holder of a handle's `push_secret`, which is only the paired broker. A push to a
  handle with the wrong secret is a 403, and many of them from one IP trip a per-IP block.
- **Who can register**: only our app, checked with App Attest. At most 10 registrations a day per App Attest key,
  and 100 a day per IP.
- **How much**: per handle, 60 pushes in 10 minutes and 1,000 a day (a busy day for Ryan is well under 200);
  `clean` pushes count half. Over the limit, the relay answers 429 with `retry-after` and the broker audits
  `relay_rate_limited` and falls back to its other transports.
- **What**: the body is at most 4 KB; `kind` is one of two values; the clear text is fixed by the relay. A
  compromised broker can only push encrypted prompts to its own paired devices, which it can do anyway.
- **Stale handles**: Apple's 410 `Unregistered` deletes the handle and returns 410 to the broker, which drops the
  device (today's `apns_device_unregistered`). A handle with no registration refresh for 180 days is deleted.
- **Kill switch**: the relay can refuse a handle, an IP or an app version.

### 3.6 What the relay can and cannot see

| Sees | Never sees |
| --- | --- |
| APNs device tokens, environment, app version | Credential names, request descriptions, machines, risk, decisions |
| The broker's IP address and when it pushes (so roughly how often you get prompts) | Which broker a device belongs to, beyond that IP |
| Ciphertext sizes | The broker URL, the user's name, any secret or credential value |
| App Attest key ids | The receipt, the list, decisions: those never go through the relay |

Apple sees the same as the relay, minus the broker's IP. This is better than today, where Apple sees the title and
credential names. The relay keeps counters, not payloads; request logs keep the handle and status for 7 days.

### 3.7 Hosting and cost

`agentsecretbroker.com` is on Cloudflare (registrar and DNS), so DNS and the site (Pages) are there whatever we
pick. The relay is small either way: one table, four endpoints, hundreds of users times tens of pushes a day. The
one hard constraint is that **APNs speaks only HTTP/2**.

| | Cloudflare Worker + D1 | Cloudflare Container behind a Worker | Self-hosted container (small VPS or Fly.io) |
| --- | --- | --- | --- |
| APNs over HTTP/2 | **Unproven.** The Workers docs do not say `fetch()` can make HTTP/2 requests to an outside host, and it has historically used HTTP/1.1 to origins, which APNs refuses. `connect()` gives raw TCP/TLS, but HTTP/2 framing (and ALPN `h2`) would be ours to write | Yes: the container runs the same Python code (`H2Sender` from `apns.py`) | Yes, same code |
| State | D1 (SQLite) | D1 or a Durable Object, through the Worker | SQLite on a volume |
| APNs key | Worker secret | Worker or container secret | a file or the host's secret store |
| Ops | none: no machine, TLS and DDoS handling by Cloudflare | little: Cloudflare runs it; containers are newer and may cold-start | patching, TLS, backups, uptime are ours |
| Cost | Workers Paid, $5 a month, well inside its included usage | Workers Paid plus container time; a few dollars a month at our size | about $5 to $10 a month |
| Rate limits, abuse | Workers rate limiting binding, WAF rules | same | ours (or Cloudflare's proxy in front, which we would use anyway) |
| Moving away | rewrite (JavaScript or TypeScript, Workers APIs) | the container moves as is | the container moves as is |

**Recommendation.** Start phase 1 with a one-day spike: a Worker that sends one push to `api.sandbox.push.apple.com`
with `fetch()`. If it works, the relay is a Worker with D1 (no machine to run). If not, run the relay as a
container, preferably a Cloudflare Container behind a small Worker (everything stays on Cloudflare, with its rate
limiting in front), else a small VPS or Fly.io machine with Cloudflare's proxy in front. Write the relay so the core
(registration, limits, envelope) does not care which, and keep the container image buildable for self-hosters
either way.

Whatever runs it, the hostname is `relay.agentsecretbroker.com`. APNs costs nothing; the Apple Developer Program
fee is already paid by TaskTask LLC.

- **Not in the home lab**: the relay serves users outside Ryan's network and must not depend on VM 122.
- The relay's APNs key is a new `.p8` used only by the relay (not the one on VM 122), so revoking one never breaks
  the other.

### 3.8 Failure modes

| Failure | What happens |
| --- | --- |
| Relay down or unreachable | The broker audits `relay_send_failed`, retries once, and sends through its other transports (Web Push, Telegram, Home Assistant) as today. The app, when open, still loads the list from the broker. Our status page says so |
| Relay rate limit | 429; the broker falls back as above and does not retry before `retry-after` |
| Apple rejects our token | The relay renews it (same rules as `ProviderToken.renew`); a bad key pages us |
| APNs key leaked | Someone can push the placeholder to devices whose tokens they also have; they cannot read or forge content. Revoke the key, deploy a new one; nothing changes for users |
| Relay database leaked | APNs tokens and hashed push secrets; useless without our APNs key |
| Device key lost (restore, reinstall) | Placeholder notifications; the app asks to pair again |
| Broker offline | No prompts: nothing is pending anyway |
| Phone cannot reach broker (no tunnel) | Same as today: the prompt arrives (decrypted), the receipt fails, Approve posts "Not sent". The watchdog's `DISARM_AFTER` keeps it from resending |
| We stop running the relay | Self-hosters point `relay_url` at their own relay (needs their own app build and key), or use Web Push or Telegram. The plan for this is in the privacy policy and README |

### 3.9 Broker changes

A `relay` notify transport next to `apns`: the same receipt watchdog, `gone` list, categories and audit events;
it encrypts the payload and posts to the device's `relay_url` instead of Apple. Config needs no key:

    "notify": [{"type": "relay"}]

with an optional `"url"` override (default `https://relay.agentsecretbroker.com`; a self-hosted relay URL otherwise). `GET
/v1/approver/config` tells the app whether the broker supports `relay` and which protocol version.

## 4. Pairing the app with a broker

### 4.1 Why OIDC is not enough

The app signs in today with your own OIDC provider (authentik for Ryan): a public client with PKCE, refresh tokens,
`approver_api.issuer` and `client_id` in the broker config. Most people who would install an app from the App
Store do not run an identity provider. Asking them to set one up loses nearly all of them.

### 4.2 QR pairing

1. The user runs `docker exec asb python -m secret_broker.pair` (a new admin command, like `python -m secret_broker.localstore`) (or opens **Pair a device** on the approval site). The broker
   prints a QR code in the terminal (and shows it on the page): `asb-approver://pair?u=<client URL>&c=<one-time
   code>&f=<TLS certificate fingerprint, if self-signed>`. The code is 128 bits, valid 10 minutes, single use.
2. The app scans it (camera), or the user types the URL and an 8-word code.
3. The app makes a P-256 key in the Secure Enclave (device auth key) and the X25519 push key (3.2), registers with
   the relay, and posts `{code, name, auth_public_key, enc_public_key, relay: {url, handle, push_secret}}` to
   `POST /v1/approver/pair`.
4. The broker checks the code, stores the device, audits `approver_device_paired` (and notifies the user's other
   approvers: "A new device was paired"), and answers with the device id and `psk`.
5. From then on, the app signs each approver API request with the device key (a short signed token per request:
   device id, timestamp, method, path, body hash), the way the broker today checks the OIDC bearer token. The
   extension signs its decisions the same way (the Secure Enclave key is in the app group's Keychain access group).

The broker's approver API accepts either OIDC (as today) or a paired device, per `approver_api.auth`. Revoking a
device on the approval site or with `python -m secret_broker.pair remove` stops both its requests and its pushes.

### 4.3 The approval site without an SSO proxy

The web approval site trusts `identity_header` from an SSO proxy. A quick-start user still needs the site to add
credentials and see the audit log. Two options for a built-in sign-in, so the proxy becomes optional:

- **Passkey sign-in** (WebAuthn) set up from the pairing terminal (`python -m secret_broker.pair --web`). Best, but the most work.
- **Approve web sign-ins from the app**: the site shows a code, the paired app approves it. Reuses pairing; no new
  secret. Recommended for v1.

Behind Home Assistant ingress the proxy is already there (section 7.2).

## 5. App Review

### 5.1 The reviewer needs to see it work

Guideline 2.1 requires a working review. A reviewer will not install a broker.

- **Recommended: demo mode in the release build.** `Demo.swift` is Debug-only today. Ship it behind **Try the demo**
  on the first screen: fixed requests, a history, and a local notification a few seconds after opening, so the
  reviewer sees a prompt with Approve and Deny, the expanded card and the detail view. Nothing leaves the device. The
  review notes explain that real use needs the user's own server, as Home Assistant's and Plex's notes do.
- **Fallback: a demo broker** we run with fake credentials only, if a reviewer insists on the real path. It costs a
  small VM and conflicts mildly with "we host nothing", so only if rejected.
- A short screen recording of real pairing and a real prompt, linked in the review notes.

### 5.2 What App Store Connect needs

| Item | What we do |
| --- | --- |
| Privacy policy URL | `https://agentsecretbroker.com/privacy`: what the relay stores (3.6), retention, that we never see secrets or requests, that the broker is the user's, the IP address the relay sees |
| Support URL | `https://agentsecretbroker.com/support`, linking GitHub issues and an email |
| Privacy labels ("nutrition") | **Identifiers: Device ID** (the APNs token, held by the relay) for App Functionality, not linked to identity, not tracking. Data sent only to the user's own broker is not collected by us; say so in the policy. No analytics, no crash reporting beyond Apple's |
| Export compliance | HTTPS plus CryptoKit's HPKE, all standard algorithms through Apple's OS: answer that the app uses only exempt, standard encryption, and set `ITSAppUsesNonExemptEncryption` to `false`. Check the current questionnaire wording when filling it in |
| Account deletion | Not needed: the app creates no account with us. Still, **Remove this device** unregisters from the relay and the broker, and the policy says so |
| Age rating | 4+ (no user content shared with others) |
| Usage strings | Camera (QR scan) is new; Local Network exists (`NSLocalNetworkUsageDescription` in `project.yml`) |
| Screenshots | `screenshots.sh` already makes them from demo data, iPhone and 13-inch iPad |

### 5.3 Guideline risks

- **2.1 / 4.2, needs a server**: accepted for many apps (Home Assistant, Plex, UniFi) with a demo; the demo mode
  covers it.
- **4.5.4, push must not be required**: the app must work with notifications off: the list, details and decisions
  load from the broker. Make sure onboarding does not block on the permission.
- **2.3, accurate metadata**: describe it as an approval app for a self-hosted server, and show demo data with no
  real names.
- **3.1.1, payments**: any paid relay tier or unlock in the app must be In-App Purchase (section 8).
- **5.1.1, data minimization**: we collect only the push token. Good.
- **Name**: "ASB Approver" must be free on the store, and the seller shown is TaskTask LLC (section 10).
- **TestFlight external testing** needs a Beta App Review of the first build: a good dry run of all of this.

## 6. The Mac app

Today: Developer ID signed, notarized, hardened runtime, **not sandboxed**, Sparkle updates, long-poll, OIDC sign-in
through `ASWebAuthenticationSession` (`OIDCClient.swift`), start at login (`LoginItem.swift`).

| | Notarized download (today) | Mac App Store |
| --- | --- | --- |
| Sandbox | not needed | required: `network.client`, Keychain, app group. Nothing in the app reads files outside its container, so this looks feasible; `LoginItem.swift` already uses `SMAppService.mainApp`, which works sandboxed |
| Updates | Sparkle (`appcast.xml`) | the store; Sparkle must be left out of that build |
| Review | none | every release |
| Universal purchase with iOS | n/a | needs the same bundle id as the iOS app; the Mac app's is `io.github.rgregg.asb-approver`, the iOS app's `com.ryangregg.asb-approver.ios`. A store build would use the iOS id; download users stay on the old one |
| Discoverability | GitHub releases | the store |

**Recommendation: keep the notarized download as the Mac app for v1**, add QR pairing to it (it shares
`ASBApproverKit`), and decide on a Mac App Store build after the iOS launch. Option meanwhile at no cost: let the
iPad app run on Apple silicon Macs (an App Store Connect checkbox); it has no menu bar icon, so it is a stopgap.

## 7. Onboarding

### 7.1 Broker quick start

One command, the local encrypted store, no vault, no proxy:

    docker run -d --name asb -p 8800:8800 -v asb-data:/data ghcr.io/rgregg/agent-secret-broker:X.Y \
      --quickstart

`--quickstart` makes the store key and the config on first run, enables `relay` notifications and device
pairing, and prints the pairing QR in `docker logs asb`. TLS: the broker makes a self-signed certificate and the QR
carries its fingerprint (the app pins it), or the user puts their own reverse proxy in front. A matching
`deploy/quickstart.yaml` compose file. The existing full setup (`docs/setup.md`) stays for Bitwarden and SSO users.

### 7.2 Home Assistant add-on

A Home Assistant add-on repository (`rgregg/asb-ha-addons`, or a folder here) wrapping the same image:

- The approval site through **ingress**: Home Assistant signs the user in and adds `X-Remote-User-Name`; the broker
  uses that as `identity_header` with the Supervisor's ingress address as its only trusted peer. No SSO proxy.
- Port 8800 published for the client API (agents and the app).
- Data in the add-on's `/data`; the local store's key in add-on options or a generated file.
- Pairing QR on the add-on's ingress page.

Home Assistant users already run a self-hosted server and know companion-app relays, so they are the likeliest
early users.

### 7.3 Reaching the broker away from home

Unchanged from `ios-approver.md` section 3, written up for users: Tailscale (simplest), or a Cloudflare Tunnel
hostname that forwards only `/v1/approver/*`. The broker option to serve the approver API on its own listener (named
there as "not built") becomes worth building, since it makes the tunnel safe without a dashboard rule.

### 7.4 The CLI

- Homebrew exists: `brew install rgregg/tap/asb`.
- Add `asb` (and `asb-root-exec`) `.deb` packages to the apt repository the Linux approver app already uses
  (`tools/make_apt_repo.sh`).
- `asb enroll` already exists; the quick start prints the enroll command.
- homebrew-core later, once there are users.

### 7.5 Docs and site

A small site at `https://agentsecretbroker.com` (Cloudflare Pages): what it is, quick start, Home Assistant, pairing, away from home, privacy policy,
support. The README links there.

## 8. Pricing

| Option | For | Against |
| --- | --- | --- |
| **Free** | Most users; it is MIT open source and anyone can build it; no StoreKit | Ryan pays the relay (about $5 to $10 a month) with nothing back; abuse costs us more |
| **Paid up front** ($4.99 to $9.99) | Simple; covers the relay; buyers are serious | Fewer users; App Store refunds; "why pay for open source" |
| **Free, relay by subscription** (IAP) | Pays for the running cost | The relay must check App Store receipts (JWS) per handle, which is account-like; Apple's 15 to 30%; churn |
| **Free with a tip jar** (IAP) | Goodwill | Rarely covers costs |

**Recommendation: free at launch**, with the rate limits above, and a tip jar later if the relay costs grow. Revisit
paid up front if abuse shows up. A subscription only if we later add a paid feature (for example the encrypted
return channel, section 9).

## 9. Phases

Sizes are rough: S is a day or two, M a week, L two to three weeks, of focused work.

| # | Phase | Size | Depends on |
| --- | --- | --- | --- |
| 0 | Decisions (section 10), DNS for `agentsecretbroker.com` and `relay.`, App Store name check, new relay APNs key | S | |
| 1 | **Relay service** in `relay/`: the Workers HTTP/2 spike first (3.7), then register, unregister, push, App Attest check, rate limits, storage, tests, deployed at `relay.agentsecretbroker.com` | L | 0 |
| 2 | **Broker `relay` transport and HPKE** (encryption, test vectors), protocol version in `/v1/approver/config` | M | 1 |
| 3 | **App**: relay registration, push key, decryption in the service extension, placeholder fallback, on-device category check | M | 1, 2 |
| 4 | **QR pairing** and device-signed requests, broker and app (iOS and Mac), revoke | L | |
| 5 | **App Review readiness**: release demo mode, camera string, privacy policy, support page, labels, export answers, screenshots | M | 3, 4 |
| 6 | **TestFlight external beta** (Beta App Review), a few outside testers | S | 5 |
| 7 | **Broker quick start**: `--quickstart`, self-signed TLS with pinning, web sign-in approved from the app, `deploy/quickstart.yaml` | L | 4 |
| 8 | **App Store release** (iOS and iPadOS) | S | 6, 7 |
| 9 | **Home Assistant add-on** | M | 7 |
| 10 | `asb` in the apt repository; docs site | S | |
| 11 | Mac App Store build (sandbox, no Sparkle, universal purchase) | M | optional |

Ryan's own setup keeps working throughout: the direct `apns` transport and OIDC stay, and he moves to `relay` when
phase 3 lands.

**Later, not in this plan**: an outside security audit of the relay, pairing and encryption; an encrypted return
channel through the relay (receipts and decisions without a tunnel, a possible paid feature); APNs on the Mac;
critical alerts.

## 10. Decisions for Ryan

1. **Name and seller.** "ASB Approver" from TaskTask LLC (team `2J65944APQ`), or another name or seller?
2. **Price.** Free at launch (recommended), paid up front, or a relay subscription?
3. **Where the relay runs.** On Cloudflare (a Worker if it can reach APNs over HTTP/2, else a Cloudflare Container)
   (recommended), or a self-hosted container on a small VPS. Either way at `relay.agentsecretbroker.com`, about $5
   to $10 a month.
4. **Pairing.** Build QR pairing and make OIDC optional (recommended), or keep OIDC as the only sign-in, which
   limits the app to people who run an identity provider?
5. **The approval site without a proxy.** Web sign-ins approved from the paired app (recommended for v1), passkeys,
   or keep the SSO proxy required outside Home Assistant?
6. **Reviewer access.** Demo mode in the release build (recommended), or a demo broker we run?
7. **Mac.** Keep the notarized download only for v1 (recommended), or also a Mac App Store build now?
8. **Home Assistant add-on.** Build it before or after the App Store release? (Recommended: right after.)
9. **Category in the clear.** If the service extension cannot change the buttons, is it fine for Apple and the
   relay to see which set of buttons a prompt has?
