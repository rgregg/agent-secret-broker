# Releasing ASB Approver on the App Store

Status: **proposed** (2026-12-29), revised after review. A plan, no code. Written against `main` at 7eed565. The
decisions Ryan needs to make are in [section 10](#10-decisions-for-ryan).

The direction: every user runs their own broker. We never host a broker, a vault or a secret. We add the smallest
service that an App Store app cannot work without: a **push relay** that holds our APNs key and forwards
notifications whose content it cannot read, the way Home Assistant's companion app relays pushes for self-hosted
Home Assistant servers. An outside security audit is left out for now (section 9, "Later").

## 1. Summary

The product domain is `agentsecretbroker.com` (decided): the site, docs, support and privacy policy live there,
and the relay at `relay.agentsecretbroker.com`.

1. **Push relay.** A small open-source service (in this repo) holds the TaskTask APNs key. The app registers with
   it (App Attest) and gets a push handle; the broker sends each prompt to the relay, end-to-end encrypted to the
   device; the app's extension (or the app, for background pushes) decrypts it. Apple and the relay see only
   "Approval request".
2. **Pairing without an identity provider.** Today the app needs your own OIDC provider and an SSO proxy. An App
   Store user needs a QR code from their broker and nothing else. Pairing and push registration are separate steps,
   so the app works with notifications off. OIDC stays as an option.
3. **A broker you can start in five minutes.** A Docker one-liner with the local encrypted store, and a Home
   Assistant add-on. The SSO proxy becomes optional.
4. **App Review.** A demo mode in the release build that works end to end on the device, a privacy manifest, a
   privacy policy and support page, privacy labels, export answers. No accounts, so no account deletion.
5. **Mac.** Keep the notarized download (Sparkle) as it is; a Mac App Store build is a later, optional phase.

## 2. Current state, and what changes

| Area | Today (in the repo) | For the App Store |
| --- | --- | --- |
| Who sends pushes | The broker itself: `secret_broker/apns.py` signs an ES256 JWT with the team's `.p8` (`key_file`, a secret file such as `/run/secrets/apns-key.p8`) and talks HTTP/2 to `api.push.apple.com` | Our APNs key cannot be given to every self-hoster. The broker sends to the **relay**; the relay alone holds the key. The direct `apns` transport stays for people who build the app under their own team |
| Payloads | Three kinds, all clear JSON through Apple: **prompts** (title, subtitle with risk and machine, the AI description or credential names, category, and `asb` with request id, device id, receipt nonce, risk and the `gone` list), **cleanup** background pushes (`content-available`, the `gone` list) and **notices** (YOLO mode, enrollments: text, no id, no `mutable-content`) | Apple and the relay see a fixed placeholder and a ciphertext for all three (3.3) |
| Device registration | App posts its APNs token to the broker (`POST /v1/approver/devices`, OIDC bearer), stored in `apns_devices.json`; `DeviceStore` drops any entry without a hex `token` | App registers its APNs token with the relay; gives the broker the handle, the push secret, its public encryption key and `features`, through the same `/devices` endpoint (OIDC or device key). `DeviceStore` gains a transport field, so direct and relay devices live side by side |
| Push payload parsing | `PushPayload(userInfo:)` (`ASBApproverKit/Push.swift`) needs `asb.v == 1`; the app's tap and button handler (`PromptNotifications.swift`), the content extension and both `removeDelivered` scans all read `userInfo["asb"]` | `PushPayload` accepts `v: 2`; the extension writes the decrypted `asb` into `userInfo` (3.3) |
| Service extension | `Sources/Receipt/NotificationService.swift`: clears stale prompts (`gone`), posts the receipt, never changes the content | Also decrypts and rewrites content, category and `userInfo`; handles notices; falls back to the placeholder if it cannot |
| App (background) | `didReceiveRemoteNotification` handles the cleanup push in the clear | Decrypts the cleanup push itself (the service extension never runs for background pushes) |
| Content extension | `Sources/Content/`: fetches the request from the broker with the app's OIDC session | Changes: reads the v2 `userInfo`, signs requests with the device key (4.2), pins a self-signed broker certificate (7.1), shows demo requests in demo mode (5.1) |
| Sign-in / pairing | OIDC with PKCE against your own provider (`approver_api.issuer`, `client_id`, both required by `secret_broker/oidc.py` and the app's `ApproverConfig`); the approval site's `/approver/link` finds the client URL; the approval site needs an SSO proxy setting `identity_header` | **QR pairing**: the broker shows a one-time code; the app gets a device credential bound to a key in its Keychain. OIDC stays as an option; `/v1/approver/config` says which modes the broker offers |
| Reaching the broker | LAN, or Tailscale away from home (`docs/proposals/ios-approver.md` section 3) | Unchanged in v1: receipts, the list and decisions go to the user's broker. Docs for Tailscale and Cloudflare Tunnel; an encrypted return channel through the relay is a later option |
| iOS distribution | TestFlight internal testing (`.github/workflows/testflight.yml`), team TaskTask LLC `2J65944APQ`, bundle `com.ryangregg.asb-approver.ios` | TestFlight external beta, then the App Store |
| Privacy manifest | none in `ios/` or `macos/` | `PrivacyInfo.xcprivacy` for the app, both extensions and `ASBApproverKit` (5.2) |
| Demo | `Sources/App/Demo.swift`, Debug builds only (`#if DEBUG`), used for screenshots; fixtures carry a real user name | A demo mode in the release build, with neutral fixtures, that works without a broker in the app, its notification buttons and the expanded card |
| Mac app | Developer ID, notarized, Sparkle updates from `appcast.xml`, hardened runtime, not sandboxed; long-polls the broker (no APNs); bundle `io.github.rgregg.asb-approver` | Unchanged at first, plus QR pairing; a sandboxed Mac App Store build later |
| Broker install | Docker image `ghcr.io/rgregg/agent-secret-broker` (plain HTTP listeners, `USER nobody`), compose with an authentik outpost (`deploy/compose.yaml`), about 30 minutes "if you already have a vault and an SSO proxy" (`docs/setup.md`) | A one-liner quick start (with built-in TLS) and a Home Assistant add-on |
| CLI | Homebrew (`brew install rgregg/tap/asb`), release tarballs; the apt repository carries only the Linux approver app; `asb` can pin target hosts' certificates, not the broker's | Add `asb` to the apt repository; `asb` learns to pin a self-signed broker |

## 3. The push relay

### 3.1 What it does, and nothing more

The relay keeps two tables:

- **attested keys**: `App Attest key id -> (attested public key, sign counter, environment, created)`;
- **handles**: `handle -> (App Attest key id, APNs token, APNs environment, bundle id, hash of push secret,
  created, last refreshed, token changed at, counters)`.

Its endpoints:

| Endpoint | Called by | Does |
| --- | --- | --- |
| `GET /v1/challenge` | the app | A fresh random challenge, single use, valid 5 minutes |
| `POST /v1/attest` | the app, once per install | The App Attest **attestation** over a challenge. The relay verifies it (3.2) and stores the key |
| `POST /v1/register` | the app | With an **assertion** from an attested key: creates a handle and returns `{handle, push_secret}` |
| `POST /v1/refresh` | the app | With an assertion: updates the APNs token of a handle that key owns. Called only when iOS gives a new token, or once a week. The handle and `push_secret` do not change |
| `POST /v1/unregister` | the app | With an assertion: deletes a handle that key owns |
| `POST /v1/push` | the broker | `Authorization: Bearer <push_secret>`, body `{handle, kind, expires_at, collapse, ct}` (3.5 for limits). The relay builds the APNs request itself and answers with a small status (3.8) |
| `GET /v1/health` | anyone | Up or not, the relay's version, the oldest broker protocol it accepts |

The relay builds the `aps` envelope itself; the broker cannot put any text in the clear part. `kind` is one of
two values; whether an alert is a prompt or a notice is only inside the ciphertext, so the relay cannot tell them
apart:

- `alert` (prompts and notices):

      {"aps": {"alert": {"title": "Approval request", "body": "Open ASB Approver to review it"},
               "mutable-content": 1, "interruption-level": "time-sensitive", "thread-id": "asb",
               "sound": "default", "category": "ASB_ENCRYPTED"},
       "e": "<base64 ciphertext>"}

  with `apns-push-type: alert`, `apns-priority: 10`. Notices go through the same path (today's `notice_payload` has
  no `mutable-content`; through the relay it must, or its text could never be shown).
- `clean`: a background push, `{"aps": {"content-available": 1}, "e": "..."}`, `apns-push-type: background`,
  `apns-priority: 5`.

`apns-expiration` is `min(expires_at, now + 3600)` (0 stays 0: "deliver now or never"); `apns-collapse-id` is
`collapse`, which the broker makes as an HMAC of the request tag (at most 64 ASCII characters), so it means nothing
to the relay.

The relay is open source in this repo (`relay/`), so anyone can read what it does and run their own. It cannot
simply reuse `H2Sender` from `secret_broker/apns.py`: that client serializes every push to a host behind one lock,
which is right for one broker and wrong for a relay shared by everyone (one slow answer from Apple would hold up
every user). The relay needs one long-lived HTTP/2 connection (or a small pool) with many concurrent streams: Go's
`net/http`, or Python `httpx` with HTTP/2. `ProviderToken`'s renewal rules carry over, with one change: today the
signed token lives only in the broker's memory, and Apple refuses a new one more often than every 20 minutes
(`TooManyProviderTokenUpdates`, `TOKEN_RENEW_MIN_S`). A relay process that restarts, cold-starts or runs as two
instances would mint a new token each time. So the relay stores the current token and when it was signed in its
database, and every process uses that one until it is 50 minutes old (one process renews it, under a lock). The
stored token is encrypted (ChaCha20-Poly1305) under a key kept outside the database, a relay secret next to the
`.p8`: a signed token alone lets anyone push through Apple for up to an hour, so a database dump must not hand one
out.

### 3.2 App Attest, registration and the handle's life

**Attest, once per install.**

1. The app makes an App Attest key (`DCAppAttestService.generateKey`).
2. It gets a challenge (`GET /v1/challenge`), calls `attestKey(keyId, clientDataHash: SHA256(challenge))`, and
   posts the attestation object to `POST /v1/attest`.
3. The relay verifies it as Apple documents: the certificate chain up to Apple's App Attest root CA, the nonce
   (built from `authData` and the client data hash) in the leaf certificate's extension
   `1.2.840.113635.100.8.2`, the `rpIdHash` (our team id and bundle id), the key id, a counter of 0, and the
   AAGUID: `appattestdevelop` is accepted only for sandbox APNs tokens, production only for production tokens.
   It stores the key id, public key and counter.

**Every later call** (`register`, `refresh`, `unregister`) carries a fresh challenge and
`generateAssertion(keyId, clientDataHash: SHA256(challenge || request body))`. The relay checks the signature with
the stored public key and that the counter went up, then stores the new counter. So only the install that created a
handle can refresh or delete it, and a captured request cannot be replayed.

**Register.** After attesting, and only once the app has an APNs token (that is, after the user allowed
notifications), the app calls `register` with the token and its environment. The relay returns a random 128-bit
`handle` and a random 256-bit `push_secret`, and stores only a hash of the secret.

**Refresh.** When iOS hands the app a different token (rare), or once a week as a heartbeat, the app calls
`refresh`. The handle and secret stay the same, so the broker is untouched. Opening the app does not call the
relay.

**Unregister, and switching brokers.** Signing out, **Remove this device**, or pairing with another broker calls
`unregister` (best effort; the broker is told as well where it can be reached) and the next push registration gets
a new handle, secret and encryption key. An old broker's pushes then fail with "handle gone" (3.8) instead of
reaching the phone.

**Where the keys live.** The App Attest key id, the push encryption private key (X25519, 3.3) and the pairing key
`psk` are in the app group's Keychain, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so the app and the
service extension can read them while the phone is locked but not before the first unlock after a restart, and they
never move to another device through a backup.

The relay never learns which broker a handle belongs to, except by the IP address it pushes from. The broker never
learns the device's APNs token.

### 3.3 Encryption

**HPKE** (RFC 9180): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, in **PSK mode**.

- **Keys.** At push registration (4.3) the app sends its X25519 public key; the broker answers with a random
  256-bit `psk` and a `psk_id` (the device id: RFC 9180 and CryptoKit both need a non-empty one). Both keep them.
- **Confidential**: only the device's private key opens a push. **Authenticated**: only a holder of `psk` (the
  broker, or the device itself) can make one the device accepts. Plain base mode would let anyone who learned the
  public key forge prompts; PSK mode stops that, and stops the relay inventing content.
- **Wire format** of `e`: base64 of `version (1 byte, 0x01) || enc (32 bytes) || ciphertext`. `info` is
  `"asb-push/1" || kind || handle` with `kind` the relay's `alert` or `clean`, which the receiver knows before
  decrypting (an alert reaches the service extension, a background push the app), so a ciphertext made for one kind
  or one device is refused as any other. No separate AAD.
- **Plaintext**, by `t` (inside the ciphertext only):
  - `alert` with `"t": "prompt"`: `{"v": 2, "t", "mid", "exp", "alert": {title, subtitle, body}, "category",
    "asb": {id, dev, rc, risk, gone}}`, the content `apns.py` sends today.
  - `alert` with `"t": "notice"`: `{"v": 2, "t", "mid", "exp", "alert": {title, body}, "asb": {"notice": true}}`.
  - `clean`: `{"v": 2, "mid", "exp", "resolved": [id, ...], "gone": [...]}`.
- **Freshness.** `mid` is a random 96-bit message id, new for every push, including the watchdog's resend of the
  same prompt (re-encrypted with a fresh `enc`; same request id and receipt nonce, as today). `exp` is the broker's
  own deadline: the request's expiry for a prompt (whatever the broker's `ttl_seconds`), a few minutes for a notice
  or cleanup. The device refuses a push past `exp` plus 10 minutes of clock slack, and keeps the last 200 `mid`s it
  accepted in the app group, refusing a repeat. That stops a relay replaying a captured push to bring back a decided
  prompt, without a fixed age limit that would break long TTLs.
- **Padding.** The plaintext is padded to the next of a few fixed sizes (512, 1024, 2048, 2816 bytes), so the
  ciphertext length tells the relay little about prompt versus notice or the size of the `gone` list.
- **Size.** APNs takes at most 4096 bytes of payload. The fixed envelope is about 230 bytes, so the relay refuses a
  `ct` over 3840 base64 characters (about 2.8 KB of plaintext). `GONE_MAX` (40 ids, about 1 KB) fits; drop to 30 if
  long descriptions get close.

**Code.** iOS 17 has HPKE in CryptoKit (`HPKE.Sender`, `HPKE.Recipient`, PSK mode included), so the app adds no
crypto of its own. The broker's pinned `cryptography` 50.0.2 has `hazmat.primitives.hpke.Suite` with this cipher
suite, but its `encrypt` does base mode only (no `psk` or `psk_id`). So the broker needs a short RFC 9180 PSK-mode
implementation over the X25519, HKDF and ChaCha20-Poly1305 primitives `cryptography` already has, tested against
the RFC's published test vectors and against CryptoKit output in CI. The decryption code goes in `ASBApproverKit`,
so the app and the extension share it.

**In the service extension** (prompts and notices):

1. Decrypt `e`. On success, set `title`, `subtitle`, `body` and `categoryIdentifier` (the real one, so the right
   buttons show), and replace `userInfo` with `{"asb": <decrypted asb>}` (no `e`), so the tap and button handler,
   the content extension and both `removeDelivered` scans read it as they read a clear push today, with
   `PushPayload` accepting `v: 2`.
2. Then, for a prompt, clear stale prompts and post the receipt as today. A notice gets neither, and its
   category is set to `ASB_NONE` (no buttons), so it never keeps `ASB_ENCRYPTED`.
3. Check on a device early that a category set by the service extension picks that category's buttons. If not,
   the category goes in the clear part instead (it reveals only which set of buttons a prompt has) and the privacy
   policy says so (decision 9).

**Background cleanup.** iOS never runs the service extension for a background push. The app decrypts `clean` in
`didReceiveRemoteNotification` and removes the notifications of the listed requests. iOS may hold or drop these
pushes, as today; the `gone` list in every prompt still covers that.

**When decryption fails.** Before the first unlock after a restart the keys cannot be read (`errSecInteractionNotAllowed`):
the placeholder shows, and the app does not treat the key as lost. If the key really is gone (reinstall, a new
phone), or the broker uses an old protocol, the placeholder shows; tapping it opens the app, which loads the pending
list from the broker and offers to register for notifications again.

### 3.4 Where App Attest is missing

`DCAppAttestService.isSupported` is false in the simulator, on Macs (including the iPad app running on an Apple
silicon Mac, section 6) and on a few old devices. There the app can still pair and use the broker; only relay
registration is affected. Options: no relay pushes there (the app works without push, as 4.5.4 requires), or
**unattested** handles with much tighter limits (1 new handle a day per IP, 100 pushes a day). Recommended: no relay
pushes from the simulator; unattested handles only if we turn on the iPad app on Mac (decision 10).

The native Mac app long-polls the broker while it runs (it is a menu bar app, always running), so it needs no relay
in v1. Development builds use the APNs sandbox; the relay serves both environments, as the broker does today.

### 3.5 Abuse and rate limits

The threat is someone using our relay to push to phones, or to make Apple throttle our key.

- **Who can push**: only a holder of a handle's `push_secret`, which is only the broker it was given to. A wrong
  secret is a 403, an unknown or deleted handle a 410; both count toward a per-IP block, so guessing handles is
  throttled too. All pushes from one IP: at most 3,000 an hour.
- **Who can register**: only our app, checked with App Attest. New handles: at most 5 a day per App Attest key and
  50 a day per IP. Refreshes: at most 10 a day per handle (the app sends about one a week). Attestations: 10 a day
  per IP.
- **How much per handle**: 60 pushes in 10 minutes and 1,000 a day (a busy day for Ryan is well under 200);
  `clean` pushes count half. Over the limit, 429 with `retry-after`; the broker audits `relay_rate_limited` and
  falls back to its other transports.
- **What**: `kind` is `alert` or `clean`; `ct` at most 3840 characters; `collapse` at most 64 ASCII characters;
  the clear text is fixed by the relay. A compromised broker can only push encrypted prompts to its own paired
  devices, which it can do anyway.
- **Apple pushing back**: on Apple's 429 or 503 the relay slows down for everyone (a shared back-off) and answers
  503 with `retry-after`, rather than hammering Apple.
- **Stale handles**: on Apple's 410 `Unregistered`, the relay deletes the handle only if its token did not change
  after Apple's timestamp (the same check as `DeviceStore.remove_if_stale` in `apns.py`), then tells the broker
  "handle gone". A handle not refreshed for 180 days is deleted.
- **Kill switch**: the relay can refuse a handle, an App Attest key, an IP or an app version.

### 3.6 What the relay can and cannot see

| Sees | Never sees |
| --- | --- |
| APNs device tokens, environment, app version, App Attest key ids | Credential names, request descriptions, machines, risk, decisions |
| The **phone's** IP address when the app attests, registers, refreshes or unregisters | Which broker a device belongs to, beyond the broker's IP |
| The **broker's** IP address and when it pushes (so roughly how often you get prompts) | The broker URL, the user's name, any secret or credential value |
| Ciphertext sizes (padded to a few fixed sizes) | The receipt, the list, decisions: those never go through the relay |

Apple sees the tokens, the timing and the ciphertext, not the IP addresses. This is better than today, where Apple
sees the title and credential names. The relay keeps counters, not payloads. Request logs keep the handle, endpoint
and status for 7 days and **no IP addresses**; IPs are held only in memory, for the per-IP limits, for at most a
day. If Cloudflare is in front (3.7) it sees the IPs too; the privacy policy says both.

### 3.7 Hosting and cost

`agentsecretbroker.com` is on Cloudflare (registrar and DNS), so DNS and the site (Pages) are there whatever we
pick. The relay is small: two tables, a handful of endpoints, hundreds of users times tens of pushes a day. Two
hard constraints: **APNs speaks only HTTP/2, and wants a few long-lived connections** (Apple treats many short
connections as a reason to throttle), and **App Attest verification** needs CBOR, an X.509 chain check and
Apple's custom certificate extension.

| | Cloudflare Worker + D1 | Cloudflare Container behind a Worker | Self-hosted container (small VPS or Fly.io) |
| --- | --- | --- | --- |
| APNs over HTTP/2 | **Unproven.** The Workers docs do not say `fetch()` can make HTTP/2 requests to an outside host, and it has historically used HTTP/1.1 to origins, which APNs refuses. `connect()` gives raw TCP/TLS, but HTTP/2 framing (and ALPN `h2`) would be ours to write | Yes, in the container | Yes |
| Long-lived APNs connections | No guarantee: isolates come and go, so connections would be short | Yes, while the container runs | Yes |
| App Attest verification | Possible but awkward with WebCrypto and JavaScript CBOR and X.509 libraries | Easy: mature Go or Python libraries | Easy |
| State | D1 (SQLite) | D1 or a Durable Object, through the Worker | SQLite on a volume |
| Ops | none: no machine, TLS and DDoS handling by Cloudflare | little: Cloudflare runs it; containers are newer and may cold-start | patching, TLS, backups, uptime are ours |
| Cost | Workers Paid, $5 a month, well inside its included usage | Workers Paid plus container time; a few dollars a month at our size | about $5 to $10 a month |
| Rate limits, abuse | Workers rate limiting binding, WAF rules | same, in the Worker in front | ours, or Cloudflare's proxy in front |
| Moving away | rewrite (JavaScript or TypeScript, Workers APIs) | the container moves as is | the container moves as is |

**Recommendation: a container** (Go, or Python with `httpx`), preferably a Cloudflare Container behind a small
Worker that does TLS, rate limits and the WAF, so everything stays on Cloudflare; else a small VPS or Fly.io machine
behind Cloudflare's proxy. A pure Worker is not worth chasing: even if `fetch()` turned out to speak HTTP/2, it
would open short connections to Apple, and App Attest is harder there. If the Cloudflare Container cold-starts too
slowly for a prompt (check in phase 1), use the VPS. Keep the container image buildable for self-hosters either way.

Whatever runs it, the hostname is `relay.agentsecretbroker.com`. APNs costs nothing; the Apple Developer Program
fee is already paid by TaskTask LLC.

- **Not in the home lab**: the relay serves users outside Ryan's network and must not depend on it.
- The relay's APNs key is a new `.p8` used only by the relay (not the one Ryan's broker uses today), so revoking one
  never breaks the other.

### 3.8 Failure modes

What `POST /v1/push` answers: `200` sent; `403` wrong secret; `410 {"error": "handle_gone"}` the handle was
unregistered, expired or refused by Apple (the broker drops that device and audits `relay_device_gone`); `413`
too large; `429` this handle's limit; `503` relay or Apple overloaded (`retry-after` on both).

| Failure | What happens |
| --- | --- |
| Relay down or unreachable | The broker audits `relay_send_failed`, retries once, and sends through its other transports (Web Push, Telegram, Home Assistant) as today. The app, when open, still loads the list from the broker. Our status page says so |
| Relay rate limit, or Apple overloaded | 429 or 503; the broker falls back as above and does not retry before `retry-after` |
| Apple rejects our token | The relay renews it (same rules as `ProviderToken.renew`); a bad key pages us |
| **APNs key leaked** | Whoever has the key **and** device tokens (from a relay database leak) can talk to Apple directly. Then they can leave out `mutable-content`, so the service extension never runs, and show **any text they like**, time-sensitive, looking like it comes from ASB Approver: a phishing risk. They cannot read real prompts, and cannot approve anything: a decision goes from the app to the broker with the app's own credential, and the app checks the request id against the broker's pending list first. Response: revoke the key in the developer portal at once (Apple stops accepting it), deploy a new one to the relay, tell users. The app's help says a prompt that does not match the app's pending list is not real. Keep the key only as a relay secret; nobody else holds it |
| Relay database leaked | APNs tokens, App Attest public keys, hashed push secrets, and the provider token encrypted under a key the database does not hold; device tokens matter only together with our APNs key or a valid provider token (above) |
| Device key lost (reinstall, new phone) | Placeholder notifications; the app offers to register for notifications again |
| Phone restarted, not unlocked yet | Placeholder until the first unlock |
| Broker offline | No prompts: nothing is pending anyway |
| Phone cannot reach broker (no tunnel) | Same as today: the prompt arrives (decrypted), the receipt fails, Approve posts "Not sent". The watchdog's `DISARM_AFTER` keeps it from resending |
| We stop running the relay | Self-hosters run their own relay with their own app build and key (the relay is open source), or use Web Push or Telegram. The privacy policy and README say so |

### 3.9 Broker changes

- A `relay` notify transport next to `apns`: the same receipt watchdog, `gone` list, categories and audit events;
  it encrypts the payload (3.3) and posts to the relay. Config needs no key:

      "notify": [{"type": "relay"}]

  with an optional `"url"` (default `https://relay.agentsecretbroker.com`).
- **The broker only ever pushes to its own configured relay URL.** The app does not send a relay URL; the broker
  announces its relay in `GET /v1/approver/config`, and the App Store app registers only with relays on its
  built-in list (ours), so an app built by someone else for their own relay changes that list. The broker requires
  `https://`, does not follow redirects, and never takes a push URL from a client: a compromised client or a leaked
  pairing code cannot make the broker post to internal addresses.
- `DeviceStore` gets a `transport` field (`apns` or `relay`): today `_load` drops any entry without a hex `token`,
  so relay devices (no token) need this before both transports can run side by side during Ryan's migration.
- `approver_api` serves `/devices`, `/devices/remove` and `/receipt` when either `apns` or `relay` is configured
  (today they answer 404 without `apns`).
- `/v1/approver/config` gains `auth` (the modes offered: `oidc`, `device`), makes `issuer` and `client_id` optional
  when OIDC is off, and adds `relay` (URL and protocol version). Older apps keep working against a broker with OIDC
  on; the app's `ApproverConfig` must accept a config without them.
- New audit events (`relay_send_failed`, `relay_rate_limited`, `relay_device_gone`, `approver_device_paired`,
  `approver_device_revoked`, `approver_pair_failed`, `web_signin_approved`) join the approver events that
  `audit_api.py` hides from agents.

## 4. Pairing the app with a broker

### 4.1 Why OIDC is not enough

The app signs in today with your own OIDC provider (authentik for Ryan): a public client with PKCE, refresh tokens,
`approver_api.issuer` and `client_id` in the broker config. Most people who would install an app from the App
Store do not run an identity provider. Asking them to set one up loses nearly all of them.

### 4.2 QR pairing (who you are)

Pairing only establishes the device's credential. It asks for no notification permission and touches no relay, so
it works the same with notifications off and on a Mac.

1. The user runs `docker exec asb python -m secret_broker.pair` (a new admin command, like
   `python -m secret_broker.localstore`), or opens **Pair a device** on the approval site. The broker prints a QR
   code (and shows it on the page): `asb-approver://pair?u=<client URL>&c=<one-time code>&f=<TLS certificate
   fingerprint, if self-signed>`. The code is 128 bits, valid 10 minutes, single use.
2. The app scans it with its camera, or the user types the URL and a **manual code** of 8 words (about 88 bits)
   shown next to the QR. A code dies after 5 wrong tries, and `POST /v1/approver/pair` allows 10 failures an hour
   per IP, so 88 bits is plenty.
3. **Confirmation, always.** Any `asb-approver://pair` link, whether scanned or opened from a web page or another
   app, shows a confirmation screen with the broker's address before anything is sent; the app never pairs on its
   own. When the URL was typed (no `f`) and the certificate is self-signed, the screen shows the certificate's
   fingerprint and asks the user to compare it with the one `pair` printed (trust on first use), then pins it.
4. The app makes a P-256 device key, in the Secure Enclave where it can (iPhones, iPads, Apple silicon Macs and
   T2 Macs with a signed build); elsewhere (Intel Macs without T2, ad-hoc signed local Mac builds, the simulator) a
   normal Keychain key, which `ASBApproverKit` falls back to. It posts `{code, name, auth_public_key}` to
   `POST /v1/approver/pair`.
5. The broker checks the code, stores the device, audits `approver_device_paired`, tells the user's other
   approvers ("A new device was paired"), and answers with the device id.
6. From then on, each approver API request carries a short token signed with the device key over: device id,
   timestamp, a random nonce, method, path **with the query string**, and a hash of the body. The broker refuses a
   timestamp more than 60 seconds off and a nonce it has seen in that window. The content extension signs its own
   requests the same way (the key is in the app group's Keychain access group).

The broker's approver API accepts either OIDC (as today) or a paired device, per `approver_api.auth`. Revoking a
device on the approval site or with `python -m secret_broker.pair remove` stops both its requests and its pushes.

### 4.3 Push registration (where to send prompts)

A separate step, after pairing or an OIDC sign-in, and again whenever needed (notifications turned on later, a lost
push key, a new handle):

1. Only when the user allows notifications: the app gets an APNs token, attests and registers with the relay the
   broker announced (3.2).
2. It posts `{handle, push_secret, enc_public_key, features}` to `POST /v1/approver/devices`, authenticated with
   the device key or the OIDC token. `features` carries `grant` as today, for the "Allow N min" categories.
3. The broker answers with the device id, `psk` and `psk_id` (3.3). For a paired device, the registration is
   attached to its existing device record from pairing (the device id in the signed token), not a second record, so
   Settings shows one entry and revoking it stops both its requests and its pushes. An OIDC sign-in gets a device
   record here, as today.

So Ryan's OIDC-signed-in iPhone moves to the relay without pairing, and a user who never allows notifications still
has a working app.

### 4.4 The approval site without an SSO proxy

The web approval site trusts `identity_header` from an SSO proxy, and refuses to start without
`approval_trusted_peers` or `approval_proxy_secret_file`. A quick-start user still needs the site to add credentials
and see the audit log. Two options for a built-in sign-in, so the proxy becomes optional:

- **Passkey sign-in** (WebAuthn), set up from the pairing terminal (`python -m secret_broker.pair --web`). Best,
  but the most work.
- **Approve web sign-ins from the app** (recommended for v1). The sign-in page shows a two-digit number; the paired
  app shows a sign-in request with three numbers and the browser's address, and the user taps the matching one. A
  wrong pick refuses that sign-in. Number matching stops someone who can open the sign-in page from getting in by
  sending prompts until the user taps yes. The session is a cookie (`Secure`, `HttpOnly`, `SameSite=Lax`), 12
  hours, renewed while in use, revocable on the Settings page. `Lax`, not `Strict`: an OAuth provider sends the
  browser back to `/oauth2/callback` from its own site (credential sign-in, `oauth2login.py`), and a link from
  another app or a notification must open signed in; `Strict` would drop the session on both. Changes stay
  protected by the existing `SameSite=Strict` CSRF cookie and the `Origin` checks on every POST.
- **From the paired app**, no sign-in page at all: when the app opens the broker's site (**Open broker**, **Open to
  enter value**), it first asks `POST /v1/approver/web-session` (signed with the device key) for a one-time link,
  valid 60 seconds, which sets the session cookie and redirects to the page. This avoids the sign-in page asking
  the user to approve it in the very app that is showing it.

When built-in sign-in is on, the broker ignores `identity_header` entirely (no proxy trust at all), so the two
cannot be mixed by mistake. Behind Home Assistant ingress, ingress plays the proxy's part (section 7.2).

## 5. App Review

### 5.1 The reviewer needs to see it work

Guideline 2.1 requires a working review. A reviewer will not install a broker.

**Recommended: demo mode in the release build.** `Demo.swift` is Debug-only today. Ship it behind **Try the demo**
on the first screen: fixed requests, a history, and, if the reviewer allows notifications, a local notification a
few seconds later, so they see a prompt with Approve and Deny, the expanded card and the detail view. Nothing leaves
the device. What that needs, beyond turning the demo on in Release:

- **Notification buttons.** `AppModel.decideFromNotification` today needs a broker session and otherwise posts "Sign
  in to ASB Approver to decide". In demo mode it decides the demo request locally and shows the result.
- **Expanded card.** The content extension loads the request from the broker and, with no session, shows "Signed
  out". Demo notifications carry a `demo` flag in `userInfo`, and the extension shows the demo request from the app
  group only when the app group also says demo mode is on (set by **Try the demo**, never while a real broker is
  set up). A `demo` flag alone, say in a forged push, does nothing.
- **Isolation.** The demo writes nothing to the real Keychain items or settings; leaving it (**Exit demo**) clears
  its notifications and returns to the first screen.
- **Without notifications.** If the reviewer declines, the demo still shows the list, details and decisions in the
  app, with a note that prompts would normally arrive as notifications (4.5.4).
- **Neutral fixtures.** Today's fixtures use Ryan's user name (`app:ryan`, "run on nas.lan as ryan" and others);
  replace them with made-up names, which the screenshots use too.

The review notes explain that real use needs the user's own server, as Home Assistant's and Plex's notes do, and
link a short screen recording of real pairing and a real prompt. They also say why the app declares
`UIBackgroundModes: remote-notification` (the encrypted cleanup push that removes decided prompts) and Local
Network access (talking to a broker on the home network), two things reviewers often ask about.

**Fallback: a demo broker** we run with fake credentials only, if a reviewer insists on the real path. It costs a
small VM and conflicts mildly with "we host nothing", so only if rejected.

### 5.2 What App Store Connect needs

| Item | What we do |
| --- | --- |
| Privacy manifest | `PrivacyInfo.xcprivacy` in the app, both extensions and `ASBApproverKit`, or App Store Connect rejects the upload (`ITMS-91053`). Required-reason APIs in use today: `UserDefaults` (`UserDefaults.standard` in the app's `AppModel.swift`, reason `CA92.1`; the app group suite in `ApprovalChoices.swift`, `1C8F.1`) and system boot time (`ProcessInfo.systemUptime` in `RefreshLock.swift`, `35F9.1`). Its collected data types match the privacy labels below; no tracking. Re-check with each release |
| Privacy policy URL | `https://agentsecretbroker.com/privacy`: what the relay stores (3.6), retention, that we never see secrets or requests, that the broker is the user's, the phone's and broker's IP addresses the relay (and Cloudflare) see in passing |
| Support URL | `https://agentsecretbroker.com/support`, linking GitHub issues and an email |
| Privacy labels ("nutrition") | **Identifiers: Device ID** (the APNs token, held by the relay) for App Functionality, not linked to identity, not tracking. Data sent only to the user's own broker is not collected by us; say so in the policy. No analytics, no crash reporting beyond Apple's |
| Export compliance | The app uses encryption beyond Apple's HTTPS: HPKE (CryptoKit) for push payloads and P-256 signatures for requests. Being Apple's standard algorithms does not by itself make that exempt. The likely grounds: mass-market encryption (ECCN 5D992.c), and the code being publicly available open source (EAR 740.13(e) / 742.15(b): a one-time notification email to BIS and the NSA naming the public repository, sent before release). Answer Apple's questionnaire on that basis rather than setting `ITSAppUsesNonExemptEncryption` to `false` by reflex, and check France's declaration rule before offering it there. Today `project.yml` sets it to `false` and `testflight.yml`'s check asserts that; if decision 11 lands on a non-exempt answer, both change with it. Ryan's call, decision 11 |
| Account deletion | Not needed: the app creates no account with us. Still, **Remove this device** unregisters from the relay and the broker, and the policy says so |
| Age rating | 4+ (no user content shared with others) |
| Usage strings | Camera (QR scan) is new; Local Network exists (`NSLocalNetworkUsageDescription` in `project.yml`) |
| App Attest entitlement | `com.apple.developer.devicecheck.appattest-environment` in `project.yml` (and the App ID's capability); `sign-archive.sh` carries it, and `testflight.yml`'s "check the exported app" step asserts it is `production` |
| Screenshots | `screenshots.sh` already makes them from demo data, iPhone and 13-inch iPad |

### 5.3 Guideline risks

- **2.1 / 4.2, needs a server**: accepted for many apps (Home Assistant, Plex, UniFi) with a demo; the demo mode
  covers it.
- **4.5.4, push must not be required**: pairing does not need notifications (4.2), and the list, details and
  decisions load from the broker without them. Onboarding asks for notifications after pairing, and "Not now" works.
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
| Sandbox | not needed | required: `network.client`, Keychain, app group. No file access outside its container, and `LoginItem.swift` already uses `SMAppService.mainApp`, which works sandboxed. To check: `PresenceReporter.swift`'s screen-lock and idle signals (`DistributedNotificationCenter` `com.apple.screenIsLocked`/`Unlocked`, `CGEventSource.secondsSinceLastEventType`, `CGSessionCopyCurrentDictionary`) and time-sensitive notifications, under the sandbox |
| Updates | Sparkle (`appcast.xml`) | the store; Sparkle must be left out of that build |
| Review | none | every release |
| Universal purchase with iOS | n/a | needs the same bundle id as the iOS app; the Mac app's is `io.github.rgregg.asb-approver`, the iOS app's `com.ryangregg.asb-approver.ios`. A store build would use the iOS id: a new app to macOS, so its Keychain items and settings do not carry over from the download (users sign in or pair again); download users stay on the old one |
| Discoverability | GitHub releases | the store |

**Recommendation: keep the notarized download as the Mac app for v1**, add QR pairing to it (it shares
`ASBApproverKit`, with the non-Secure-Enclave fallback of 4.2), and decide on a Mac App Store build after the iOS
launch. The iPad app can also run on Apple silicon Macs (an App Store Connect checkbox), but there App Attest is
missing, so it gets relay pushes only if we accept unattested handles (3.4); and it has no menu bar icon. Leave it
off unless Ryan wants it (decision 10).

## 7. Onboarding

### 7.1 Broker quick start

One command, the local encrypted store, no vault, no proxy:

    docker run -d --name asb -p 8800:8800 -p 8801:8801 -v asb-data:/data \
      ghcr.io/rgregg/agent-secret-broker:X.Y --quickstart

`--quickstart` makes the store key and the config on first run, enables `relay` notifications, device pairing and
built-in web sign-in (4.4), and prints the pairing QR and the `asb enroll` command in `docker logs asb`. A matching
`deploy/quickstart.yaml` compose file. The existing full setup (`docs/setup.md`) stays for Bitwarden and SSO users.

What it takes beyond the flag, from the current code:

- **TLS in the broker.** `serve()` starts plain HTTP servers only. Quick start needs a TLS listener with a
  self-signed certificate it makes on first run (names: `localhost`, the container's hostname and any `--name`
  given; the LAN IP when the user passes it), renewed before expiry, its key mode 0600. Users with their own
  reverse proxy keep plain HTTP behind it.
- **`asb` pinning the broker.** `asb` pins target hosts' certificates (`tls_fingerprint`) but not the broker's.
  `asb enroll` and `client.json` gain the broker's fingerprint, from the line quick start prints.
- **The approval site port.** 8801 must be published (above) once built-in sign-in replaces the proxy, and it is
  TLS too.
- **`/data` permissions.** The image runs as `nobody` and does not create `/data`, so a fresh named volume mounts
  `root:root` and the first write fails. The Dockerfile creates `/data` owned by 65534 before `USER nobody`.
- **Safari does not know the pin.** **Open broker** and **Open to enter value** open the site in Safari, which shows
  a full-screen certificate warning for a self-signed broker. Either open those pages in an in-app web view that
  checks the pinned fingerprint, or have the docs offer installing the broker's certificate as a trusted profile,
  or recommend a real certificate (Tailscale's HTTPS certificates, a Cloudflare Tunnel, or a reverse proxy with
  Let's Encrypt). Recommended: the in-app web view for those two pages, signed in through the one-time link of 4.4,
  and docs recommending a real certificate. Caveat: Google and other large providers refuse OAuth sign-in inside an
  embedded web view (`disallowed_useragent`), so signing in to an `oauth2` credential on a self-signed broker must
  happen in a desktop browser, or the broker needs a real certificate.

### 7.2 Home Assistant add-on

A Home Assistant add-on repository (`rgregg/asb-ha-addons`, or a folder here) wrapping the same image:

- The approval site through **ingress**: Home Assistant signs the user in and adds `X-Remote-User-Name`; the broker
  uses that as `identity_header` with the Supervisor's ingress address (`172.30.32.2`) as its only trusted peer. No
  SSO proxy.
- Ingress serves the site under `/api/hassio_ingress/<token>/`, given in `X-Ingress-Path`. The approval site uses
  root-relative links and checks `Origin` against `approve_base_url`; it needs to build links from `X-Ingress-Path`
  (or use relative ones) and accept the Home Assistant origin for its CSRF checks when running behind ingress.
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
- `asb enroll` already exists; the quick start prints the enroll command with the broker's fingerprint (7.1).
- homebrew-core later, once there are users.

### 7.5 Docs and site

A small site at `https://agentsecretbroker.com` (Cloudflare Pages): what it is, quick start, Home Assistant,
pairing, away from home, privacy policy, support. The README links there.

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
| 0 | Decisions (section 10), DNS for `agentsecretbroker.com` and `relay.`, App Store name check, new relay APNs key, App Attest capability on the App ID | S | |
| 1 | **Relay service** in `relay/`: challenge, attest, register, refresh, unregister, push (`alert` and `clean`), App Attest verification, rate limits and back-off, storage (including the shared APNs provider token), a concurrent HTTP/2 client, tests, deployed at `relay.agentsecretbroker.com`; check Cloudflare Container start-up time | L | 0 |
| 2 | **Broker**: `relay` transport, HPKE PSK mode (RFC vectors, CryptoKit cross-test), padding, `DeviceStore` transport field, `/devices` with either transport, `/v1/approver/config` `auth` and `relay`, hidden audit events | M | 1 |
| 3 | **App**: attest and relay registration, push key and `psk` in the group Keychain, decryption in the service extension (content, category, `userInfo`, notices), cleanup decryption in the app, `PushPayload` v2, replay ring, placeholder fallback, on-device category check | M | 1, 2 |
| 4 | **QR pairing** separate from push registration, device-signed requests (app, content extension, Mac), confirmation screen, Secure Enclave fallback, revoke, pairing rate limits | L | |
| 5 | **App Review readiness**: release demo mode (notification buttons, expanded card, isolation, neutral fixtures), privacy manifests, camera string, App Attest entitlement checks in CI, privacy policy, support page, labels, export answers (and the BIS/NSA notice if that is the basis), review notes, screenshots | M | 3, 4 |
| 6 | **TestFlight external beta** (Beta App Review), a few outside testers | S | 5 |
| 7 | **Broker quick start**: `--quickstart`, the TLS listener and certificate, `asb` broker pinning, `/data` ownership in the image, web sign-in with number matching (`SameSite=Lax` session), the app's one-time web-session link, the in-app web view for pinned pages, `deploy/quickstart.yaml` | L | 4 |
| 8 | **App Store release** (iOS and iPadOS) | S | 6, 7 |
| 9 | **Home Assistant add-on**, with ingress path and origin support in the approval site | M | 7 |
| 10 | `asb` in the apt repository; docs site | S | |
| 11 | Mac App Store build (sandbox checks above, no Sparkle, universal purchase) | M | optional |

Ryan's own setup keeps working throughout: the direct `apns` transport and OIDC stay, and his OIDC-signed-in iPhone
moves to `relay` through push registration (4.3) when phase 3 lands, without pairing.

**Later, not in this plan**: an outside security audit of the relay, pairing and encryption; an encrypted return
channel through the relay (receipts and decisions without a tunnel, a possible paid feature); APNs on the Mac;
critical alerts.

## 10. Decisions for Ryan

1. **Name and seller.** "ASB Approver" from TaskTask LLC (team `2J65944APQ`), or another name or seller?
2. **Price.** Free at launch (recommended), paid up front, or a relay subscription?
3. **Where the relay runs.** A container on Cloudflare (a Cloudflare Container behind a small Worker) (recommended),
   or the same container on a small VPS. Either way at `relay.agentsecretbroker.com`, about $5 to $10 a month.
4. **Pairing.** Build QR pairing and make OIDC optional (recommended), or keep OIDC as the only sign-in, which
   limits the app to people who run an identity provider?
5. **The approval site without a proxy.** Web sign-ins approved from the paired app by matching a number
   (recommended for v1), passkeys, or keep the SSO proxy required outside Home Assistant?
6. **Reviewer access.** Demo mode in the release build (recommended), or a demo broker we run?
7. **Mac.** Keep the notarized download only for v1 (recommended), or also a Mac App Store build now?
8. **Home Assistant add-on.** Build it before or after the App Store release? (Recommended: right after.)
9. **Category in the clear.** If the service extension cannot change the buttons, is it fine for Apple and the
   relay to see which set of buttons a prompt has?
10. **iPad app on Macs.** Leave it off (recommended), or turn it on, which means accepting notification
    registrations we cannot verify came from our app (with tight limits)?
11. **Export compliance.** Rely on the open-source route (a one-time email to the US government naming the public
    repository) and the mass-market rule, as recommended, or get advice before answering Apple's encryption
    questions? And offer it in France at launch or not?
12. **Self-signed brokers.** For a quick-start broker without a real certificate, open the broker's pages in an
    in-app browser that trusts the pinned certificate (recommended), or require a real certificate (Tailscale,
    Cloudflare Tunnel or a reverse proxy) for the approval site?
