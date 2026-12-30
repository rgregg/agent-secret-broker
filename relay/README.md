# ASB push relay

The push relay from [the App Store plan](../docs/proposals/app-store-release.md) (section 3): a small service that
holds our APNs key and forwards notifications whose content it cannot read. The app registers with it (App Attest)
and gets a **handle**; the user's broker posts HPKE ciphertext for that handle; the relay wraps it in a fixed
"Approval request" envelope and sends it to Apple over HTTP/2. Brokers, vaults and secrets stay with the user.

One OCI image runs on **Google Cloud Run**, **Cloudflare Containers** or any container host: it listens on `$PORT`,
keeps no state in the instance, reads its configuration from the environment, answers `GET /v1/health`, and on
`SIGTERM` stops taking requests, finishes the ones in flight (8 s) and exits.

    relay/
      asb_relay/        the service (Python 3.12, aiohttp, httpx with HTTP/2, cryptography, cbor2, psycopg)
      tests/            unittest suite (SQLite, or Postgres with RELAY_TEST_DATABASE_URL)
      devtools/         fake APNs (HTTP/2 + TLS), fake App Attest CA and device, smoke.sh
      deploy/           Cloudflare Worker + wrangler.jsonc, Cloud Run service.yaml
      Dockerfile        targets: relay (default), fake-apns (development only)
      compose.yaml      Postgres + fake APNs + relay, for development

## Choices

**Python.** The plan allowed Go or Python with `httpx`. The broker is Python, so the people and agents who change it
read this without switching languages, and the provider-token rules and APNs error handling follow
`secret_broker/apns.py` line by line. `httpx` with `h2` multiplexes every push over a few long-lived connections
per APNs host (tested against a real HTTP/2 server: 40 pushes in flight at once on one connection). An idle
connection is kept for an hour (Apple asks for connections to stay open, not one per burst), and a push that finds
its connection already closed by Apple is retried once on a new one; a timeout or a read error is never retried, as
Apple may have delivered it.

**Postgres, with SQLite for development.** The store has to be shared by every instance (handles, App Attest
counters, one-time challenges, per-handle limits, the provider token and Apple's back-off), and both hosts run
instances that come and go with no disk that survives them. A Postgres URL works the same from both: Cloud SQL or
any managed Postgres from Cloud Run, and an internet-reachable Postgres (Neon, Supabase, Cloud SQL with a public IP
and TLS) from a Cloudflare Container. D1 or a Durable Object would tie the relay to Cloudflare (the container
cannot reach D1 except through the Worker), and Firestore to Google. SQLite (`sqlite:///path`) is for tests, the
local stack and a single self-hosted instance only: it is not shared between machines. Every write two instances
may race on is one atomic statement (an insert that fails on a spent challenge, a compare-and-set `UPDATE` for App
Attest counters and the provider token, an upsert for counters, one `DELETE` for the handles over the per-key cap),
so the code and SQL are the same on both. The schema is created on start under a Postgres advisory lock and its
version is one row.

## API

All bodies are JSON. Errors are `{"error": "<label>"}` from a fixed set, with `retry-after` on 429 and 503.

| Endpoint | Caller | Auth | Body | Answer |
| --- | --- | --- | --- | --- |
| `GET /v1/health` | anyone | none | | `{status, version, protocol, min_broker_protocol, git_sha}`; 503 while shutting down |
| `GET /v1/challenge` | app | none | | `{challenge, expires_in: 300}`; single use, any instance. Stateless: an expiry, a nonce and an HMAC tag (under a key derived from `RELAY_TOKEN_KEY`), so handing one out writes nothing; only a challenge that is used is recorded, until 2 minutes after it expires (more than the 60 s clock difference allowed between instances; a challenge dated further ahead than that is refused) |
| `POST /v1/attest` | app, once per install | the attestation | `{key_id, attestation, challenge}` (standard base64; `clientDataHash` = SHA-256 of the challenge string's UTF-8 bytes) | 201 `{status, environment}` |
| `POST /v1/register` | app | assertion | `{apns_token (hex), environment: sandbox\|production, app_version}` | 201 `{handle, push_secret}` |
| `POST /v1/refresh` | app | assertion | `{handle, apns_token, environment, app_version}` | 200; handle and secret unchanged |
| `POST /v1/unregister` | app | assertion | `{handle}` | 200 |
| `POST /v1/push` | broker | `Authorization: Bearer <push_secret>` | `{handle, kind: alert\|clean, expires_at, collapse?, ct}` | 200 `{status: "sent"}` |

**Assertions.** `register`, `refresh` and `unregister` carry three headers: `X-ASB-Key-Id` (the App Attest key id,
standard base64), `X-ASB-Challenge` (a fresh challenge) and `X-ASB-Assertion` (standard base64 of
`generateAssertion(keyId, clientDataHash: SHA256(client_data))`), where `client_data` is
`"POST /v1/register\n" || challenge_utf8 || "\n" || raw request body` (the method and path of the call itself).
Binding the endpoint means an assertion made for one call cannot be replayed as another (a `refresh` body as an
`unregister`), and a body with any field the endpoint does not take is refused. The relay checks the signature with
the attested key, the app id, and that the counter went up (a compare-and-set, so a replay fails on every
instance). A key only touches its own handles.

**Attestation.** Verified as Apple documents: the chain to Apple's App Attestation Root CA
(`asb_relay/apple_app_attestation_root_ca.pem`, SHA-256 `1C:B9:82:3B:...:42:C9:32`), the nonce in extension
`1.2.840.113635.100.8.2`, the `rpIdHash` against `RELAY_APP_IDS`, the key id, a counter of 0, the credential id and
the AAGUID. `appattestdevelop` keys register only `sandbox` tokens, production keys only `production` tokens. Tested
against a real iOS 14.4 attestation and assertion (`tests/fixtures/`, from the Apache-2.0
`veehaitch/devicecheck-appattest` project), which also settles that the assertion signature is ECDSA-SHA256 over
the nonce (a double hash), as the app's CryptoKit code will produce.

**Push.** The relay builds the whole APNs request; nothing the broker sends reaches the clear part:

- `alert`: `{"aps": {"alert": {"title": "Approval request", "body": "Open ASB Approver to review it"},
  "mutable-content": 1, "interruption-level": "time-sensitive", "thread-id": "asb", "sound": "default",
  "category": "ASB_ENCRYPTED"}, "e": ct}`, `apns-push-type: alert`, priority 10.
- `clean`: `{"aps": {"content-available": 1}, "e": ct}`, `apns-push-type: background`, priority 5.
- `ct`: standard base64, at most 3840 characters, decoding to at least 49 bytes that start with the wire version
  `0x01` (the relay checks only that framing; it cannot decrypt). `collapse`: 1 to 64 printable ASCII characters,
  sent as `apns-collapse-id`. `expires_at`: unix seconds; `apns-expiration` is `min(expires_at, now + 3600)`, `0`
  stays `0`, a time already past is refused (400 `expired`). The topic is the bundle id the app attested with.
- Optional `X-ASB-Relay-Protocol: <n>`: below `min_broker_protocol` is 400 `protocol_unsupported`.

| `/v1/push` answer | Meaning (what the broker does) |
| --- | --- |
| 200 `sent` | Apple took it |
| 400 `bad_request`, `bad_kind`, `bad_ciphertext`, `bad_collapse`, `expired` | a broker bug |
| 401 `unauthorized` | no bearer secret |
| 403 `forbidden` | wrong secret for the handle |
| 403 `blocked` | the operator's kill switch covers this handle, key or app version (possibly only for a while): keep the device, fall back to other transports |
| 410 `handle_gone` | unregistered, not refreshed for 180 days, or Apple said `Unregistered` (and the token did not change since): drop the device, audit `relay_device_gone` |
| 413 `too_large` | `ct` too long, or the payload over 4096 bytes |
| 429 `rate_limited` / `ip_blocked` | a limit below, or Apple's 429 for this device; wait `retry-after`, fall back to other transports |
| 502 `apns_rejected` + `reason` | Apple refused this device (`BadDeviceToken`, `DeviceTokenNotForTopic`, ...); the handle is kept, as the broker's own `apns` transport keeps the device |
| 503 `apns_unavailable` / `retry` | Apple overloaded (shared back-off), unreachable, our provider token refused, or Apple's `TooManyProviderTokenUpdates` (a shared back-off of 60 s, logged as an error); `retry` = the token changed while Apple said gone |

## Limits

| What | Limit | Where counted |
| --- | --- | --- |
| challenges | 120 an hour per IP | memory |
| attestations | 10 a day per IP | memory |
| register, refresh, unregister calls | 120 an hour per IP | memory |
| new handles | 5 a day per App Attest key, 50 a day per IP; at most 5 live per key (the oldest is dropped) | database, memory |
| refreshes | 10 a day per handle | database |
| pushes | 3,000 an hour per IP; 60 in 10 minutes and 1,000 a day per handle, `clean` counting half | memory, database |
| failures (wrong secret, unknown handle, bad attestation, assertion or challenge) | 20 an hour per IP, then that IP is refused for the rest of the hour | memory |
| Apple's 503/500 | every instance stops sending for `retry-after` (default 30 s, at most 300) | database |
| Apple's 429 (one device) | that handle waits `retry-after` (default 60 s) | database |
| stale handles | deleted after 180 days without a refresh | database (sweep every ~10 min) |

Per-IP counts are in memory by design (no IP address ever reaches the database or the logs), held as a keyed hash,
only for the current window. An IPv6 client counts as its /64, an IPv4-mapped address as the IPv4 one, and an
address that does not parse (or a repeated client-IP header) as one shared `unknown` client. The failure counter
behind the per-IP block has its own table, so a flood of other requests cannot evict it. With N instances each counts on its own, so the per-IP limits are effectively N
times looser: the Cloudflare Worker adds an edge limit for that reason, and on Cloud Run put Cloud Armor or
Cloudflare's proxy in front if abuse shows up.

**Kill switch**: `python -m asb_relay.admin block handle|key|app_version VALUE` (and `unblock`, `blocks`);
IPs and networks through `RELAY_BLOCKED_IPS`.

## What it stores and logs

The database holds App Attest public keys and counters; handles (APNs token, environment, topic, a SHA-256 of the
push secret, app version, created, refreshed and token-changed times, a push count); one-time challenges;
rate-limit counters keyed by handle or key id; the provider token, one row per APNs key id, sealed
(ChaCha20-Poly1305, under `RELAY_TOKEN_KEY`, bound to its team, key id and issue time); Apple's back-off time; kill-switch entries. Never a payload,
a push secret, or an IP address.

Logs are one JSON line per request: method, route, status, duration, the handle when there is one, and Apple's
status and reason for a push. No bodies, secrets, ciphertexts, device tokens or IP addresses (tests check this;
`httpx`, whose request lines carry the device token in the URL, is held at WARNING). Keep request logs 7 days on
the host (Cloud Logging bucket retention, or Workers Logs' own retention).

**The provider token, shared.** Every instance uses the token stored in the database until it is 50 minutes old.
Renewal is a compare-and-set on the stored row, so when two instances renew at once one token wins and the loser
uses it, never its own; a restart or a cold start reads it back rather than minting. The row carries a version
counter, so two renewals in the same second still conflict, and each key id has its own row, so during a key
rotation old and new instances do not overwrite each other. After Apple refuses a token (`ExpiredProviderToken`,
`InvalidProviderToken`) it is renewed only if the newest token known (ours or the stored one) is at least 20 minutes
old; younger means the key is wrong, which is logged as an error (page on it). A stored token that cannot be
unsealed (a different `RELAY_TOKEN_KEY`) and is younger than that is not replaced: that push answers 503.

## Configuration

| Variable | Required | Meaning |
| --- | --- | --- |
| `RELAY_DATABASE_URL` or `RELAY_DATABASE_URL_FILE` | yes | `postgresql://user:pass@host/db?sslmode=require`, or `sqlite:///path` (one instance) |
| `RELAY_APP_IDS` | yes | `TEAMID.bundle.id`, comma separated (ours: `2J65944APQ.com.ryangregg.asb-approver.ios`) |
| `RELAY_APNS_TEAM_ID`, `RELAY_APNS_KEY_ID` | yes | the relay's own `.p8` key (not the one Ryan's broker uses) |
| `RELAY_APNS_KEY` or `RELAY_APNS_KEY_FILE` | yes | the `.p8` (PEM) |
| `RELAY_TOKEN_KEY` or `RELAY_TOKEN_KEY_FILE` | yes | 32 random bytes, base64: `python -m asb_relay.admin gen-token-key`. The same on every instance; keep it next to the `.p8`, never in the database |
| `PORT` | no (8080) | listen port |
| `RELAY_CLIENT_IP` | no (`peer`) | where the caller's address is: `peer`, `header:<name>` (a header the platform sets and the client cannot), `xff:<n>` (n-th from the right of `X-Forwarded-For`) |
| `RELAY_ENVIRONMENTS` | no (both) | `production`, `sandbox` |
| `RELAY_BLOCKED_IPS` | no | addresses or CIDR networks to refuse |
| `RELAY_LOG_LEVEL` | no (`info`) | |
| `RELAY_APNS_PRODUCTION_URL`, `RELAY_APNS_SANDBOX_URL`, `RELAY_APNS_CA_FILE`, `RELAY_DEV_APPATTEST_ROOT_FILE`, `RELAY_DEV_MODE` | development only | a fake APNs and a test App Attest root. The relay refuses to start with any of them unless `RELAY_DEV_MODE=1`, refuses APNs URLs that are not `https://host[:port]`, and refuses dev mode while either APNs URL names Apple's host (in any case, with any port) |
| `RELAY_GIT_SHA` | no | set by the image build; shown in `/v1/health` |

## Development

    pip install -r relay/requirements-dev.txt
    cd relay && python -m unittest discover -s tests -t tests            # SQLite
    RELAY_TEST_DATABASE_URL=postgresql://... python -m unittest discover -s tests -t tests

    relay/devtools/smoke.sh     # builds the image, starts compose.yaml (Postgres, fake APNs, relay),
                                # attests and registers a fake device, pushes both kinds, checks the fake APNs

`compose.yaml` runs the real image against Postgres and `devtools/fake_apns.py` (HTTP/2 over TLS, refuses
HTTP/1.1, answers Apple's errors by token prefix), with a throwaway APNs key and a test App Attest root made by
`devtools/fake_device.py init`. CI (`.github/workflows/ci.yml`, job `relay`) runs the tests on SQLite and on
Postgres, builds the image and runs `smoke.sh`. It deploys nothing.

## Deploy: Cloud Run

Not done yet; no cloud resources exist. With `PROJECT` and `REGION` chosen:

1. Postgres: a Cloud SQL instance (or any managed Postgres), a `relay` database and user.
2. Secrets in Secret Manager: `relay-database-url`, `relay-token-key` (`gen-token-key`), `relay-apns-key-id`,
   `relay-apns-key` (the new relay-only `.p8`). A service account `asb-relay@PROJECT` with
   `roles/secretmanager.secretAccessor` (and `roles/cloudsql.client` for Cloud SQL).
3. Image: `docker build -t REGION-docker.pkg.dev/PROJECT/asb/asb-relay:SHA relay/ && docker push ...` (or Cloud
   Build), `linux/amd64`.
4. `gcloud run services replace relay/deploy/cloudrun/service.yaml --region REGION`, then
   `gcloud run services add-iam-policy-binding asb-relay --member=allUsers --role=roles/run.invoker`.
5. Domain: `relay.agentsecretbroker.com` as a Cloud Run domain mapping (keep `RELAY_CLIENT_IP=xff:1`).

**Never set `RELAY_CLIENT_IP=header:cf-connecting-ip` on Cloud Run with `ingress: all`.** Anyone can call the
public `*.run.app` URL directly with a made-up `CF-Connecting-IP` on every request, and walk past every per-IP
limit, the failure block and `RELAY_BLOCKED_IPS`. Cloud Run's ingress setting has no Cloudflare allow-list. To put
Cloudflare's proxy in front, use an external Application Load Balancer with a Cloud Armor rule that admits only
Cloudflare's ranges, set `ingress: internal-and-cloud-load-balancing`, and only then trust that header. Otherwise
use Cloudflare Containers (below), where the Worker sets the address header itself.

Notes: `minScale: 1` with CPU always allocated keeps one warm instance (no cold start before a prompt, the APNs
connection stays open; a few dollars a month). Cloud Run sends `SIGTERM` and allows 10 s; the relay uses 8.
`xff:1` takes the address Google's front end appends to `X-Forwarded-For`: check it on the first deploy (with an
external load balancer in front it is `xff:2`).

## Deploy: Cloudflare Containers

Not done yet. `relay/deploy/cloudflare/` has the Worker (`src/index.js`) and `wrangler.jsonc`:

- The Worker serves `relay.agentsecretbroker.com` (TLS and WAF are Cloudflare's), refuses anything but the seven
  routes, applies a coarse per-IP edge limit (Workers rate limiting binding), overwrites `x-relay-client-ip` with
  `cf-connecting-ip`, and sends each request to one of a fixed pool of three stateless container instances
  (`instance-0..2`), each a Durable Object that starts the image with Internet access (APNs and Postgres) and waits
  for `/v1/health`. The container runs with `RELAY_CLIENT_IP=header:x-relay-client-ip`; containers are reachable
  only through the Worker, so the header cannot be forged.
- Postgres must be reachable from the Internet with TLS (Neon, Supabase, Cloud SQL public IP); Hyperdrive serves
  Workers, not containers.
- Secrets: `wrangler secret put RELAY_DATABASE_URL` (and `RELAY_APNS_KEY_ID`, `RELAY_APNS_KEY`, `RELAY_TOKEN_KEY`);
  the Worker passes them to the container's environment when it starts it.
- `npx wrangler deploy` from `relay/deploy/cloudflare` builds `relay/Dockerfile` and deploys both.
- Phase 1 still has to measure the cold start (plan 3.7): the inactivity timeout is 30 minutes, so a quiet relay
  starts a container on the next push. If that start is too slow for a prompt, raise the timeout or use Cloud Run
  with `minScale: 1`.

## Where this reads the plan a certain way

- **Apple's 429 backs off one handle, not everyone.** The plan says the relay slows down for everyone on Apple's 429
  or 503. Apple's 429 means "too many requests to this device token", so a global back-off would let one broker
  stall every user by pushing to its own phone. 503 and 500 back off everyone; 429 backs off that handle. The one
  exception is 429 `TooManyProviderTokenUpdates`, which is about our provider token, not a device: that backs off
  everyone for 60 s.
- **`BadDeviceToken` and `DeviceTokenNotForTopic` keep the handle** and answer 502 `apns_rejected` (not in the
  plan's list of answers), as the broker's `apns` transport keeps the device: a configuration mistake (a wrong topic
  or environment) must not delete every registration. Only `Unregistered` deletes, under the token-changed check.
- **400, 401 and 502 answers** are added for malformed requests, a missing secret and Apple refusing a device.
- **At most 5 live handles per App Attest key**; registering a sixth drops the oldest (its broker gets
  `handle_gone`). The plan limits new handles a day but not the total, and an `unregister` that never arrived
  (switching brokers offline) would otherwise leave old handles reachable.
- **A push whose `expires_at` has passed is refused** rather than sent with an expiration in the past.
- **The challenge string's bytes** are what the app hashes (`SHA256(challenge)` for attest, `SHA256(client_data)`
  above for assertions): the plan does not say whether the challenge is raw bytes or text.
- **A kill-switch block answers 403 `blocked`, not 410.** A block may be temporary, and a 410 tells the broker to
  drop the device for good.
- **Unattested handles** (decision 10) are not built: no App Attest, no relay registration.
- **The request log keeps the handle** (as the plan says), and the per-IP block is a fixed count (20 failures an
  hour), which the plan leaves open.

## What the broker and the app need next

**Broker** (phase 2, plan 3.9): a `relay` notify transport that posts to its configured relay URL only (`https://`,
no redirects), with `Authorization: Bearer <push_secret>` and `X-ASB-Relay-Protocol: 1`; HPKE PSK mode
(RFC 9180 vectors, CryptoKit cross-test), the `0x01 || enc || ciphertext` wire format with `info =
"asb-push/1" || kind || handle`, and padding to 512/1024/2048/2816 bytes, so `ct` stays within 3840 base64
characters; `collapse` as an HMAC of the request tag (at most 64 ASCII characters) and `expires_at` the broker's own
deadline (in the future, or 0); the answers above mapped to audit events (`relay_send_failed` on 5xx or no answer,
`relay_rate_limited` on 429 honouring `retry-after`, `relay_device_gone` on 410 dropping the device, 403 `blocked`
keeping it, a broker bug on 400/413) with fallback to its other transports; `DeviceStore`'s `transport` field; `/devices` accepting `{handle,
push_secret, enc_public_key, features}`; the relay URL in `/v1/approver/config`.

**App** (phase 3): the App Attest entitlement and `DCAppAttestService` key in the group Keychain; `GET
/v1/challenge` then `attestKey(keyId, clientDataHash: SHA256(Data(challenge.utf8)))` and `POST /v1/attest`; for
register, refresh and unregister, a fresh challenge and `generateAssertion(keyId, clientDataHash:
SHA256(Data("POST \(path)\n\(challenge)\n".utf8) + body))` with the exact body bytes sent, only the fields the
endpoint takes, and the three `X-ASB-*` headers; standard
base64 for key ids, attestations and assertions; `register` only after the user allowed notifications, with the
token as lowercase hex, `environment` matching the build (`sandbox` for development keys) and `app_version`;
`refresh` when iOS gives a new token or once a week; `unregister` on sign-out, remove or switching brokers; a 410 on
refresh means register again. Then the decryption side (service extension, background `clean`, `PushPayload` v2) as
plan 3.3 describes. Only relays on the app's built-in list.

**Ops** (phase 0/1): the relay-only `.p8` key, a Postgres, the secrets above, the domain, and the cold-start check
on Cloudflare.
