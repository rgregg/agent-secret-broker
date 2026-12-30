# Quick start: run your own broker

This gets a broker running on any machine with Docker in a few minutes: the credentials in an encrypted file
(no vault), HTTPS and the approver's sign-in from a bundled [Caddy](https://caddyserver.com), and nothing to edit.
For Bitwarden or Vaultwarden, or your own SSO proxy (authentik, Authelia, oauth2-proxy), use the full
[setup](setup.md) instead.

You need Docker with Compose v2.23 or newer (`docker compose version`), on Linux (amd64 or arm64: a Raspberry Pi 4 or 5
with a 64-bit OS works), macOS or Windows (Docker Desktop).

## 1. Start it

    mkdir asb && cd asb
    curl -fsSLO https://raw.githubusercontent.com/rgregg/agent-secret-broker/main/deploy/quickstart/compose.yaml
    echo "ASB_HOST=asb.example.com" > .env        # the name you will open in a browser; see "HTTPS" below
    docker compose run --rm broker setup
    docker compose up -d

`setup` runs once. It makes the encrypted store and its key, a long random password for the approval site and a
secret only the proxy and the broker share, and prints this **once, to your terminal only** (not to the container
log):

    Agent Secret Broker is set up. This is shown ONCE, here only (not in the container log).

      Approval site   https://asb.example.com
      User            admin
      Password        k7m2q-xh4pt-9wnra-3cvbe

      Store recovery key (opens the credential store if /data/store_key is ever lost; keep it offline,
      for example in your password manager):
          5Zt0...

    Next:
      1. docker compose up -d
      2. Open https://asb.example.com and sign in.
      3. On each machine where an agent runs, install asb and enroll it (you approve it on the approval site):
             asb enroll --name "$(hostname)" --url https://asb.example.com:8443
         On this Docker host itself you can also use --url http://127.0.0.1:8800.
      4. Add credentials on the approval site (Credentials), or with `asb store`.

Save the password and the recovery key in your password manager. Lost the password? `docker compose run --rm
broker reset-password`, then `docker compose restart proxy`.

## 2. Connect an agent

On each machine where an agent runs, install `asb` ([install.md](install.md#2-asb-the-command-line-every-agent-machine):
`brew install rgregg/tap/asb`, or the release archive for Linux and macOS), then:

    asb enroll --name build-box --url https://asb.example.com:8443

It prints a confirmation code; approve the card with the same code on the approval site. Then teach the agent to
use it: `asb agent-setup` ([cli.md](cli.md#teaching-an-agent-to-use-it)).

Add credentials on the approval site (**Credentials**, **New credential**), or from an agent's machine with
`asb store` (you approve it). Turn on notifications on the approval site (**Settings**, **Enable on this device**)
so you hear about requests; Web Push needs a certificate the browser trusts (see below).

## What runs

| | |
|---|---|
| `broker` | The broker, as uid 65534 with a read-only root file system and no capabilities. Its client API is also published on `127.0.0.1:8800` (plain HTTP, this host only) for agents on the Docker host |
| `proxy` | Caddy, also as uid 65534 with no capabilities. `https://ASB_HOST` (port 443) is the approval site behind the password; `https://ASB_HOST:8443` is the client API agents use; port 80 answers Let's Encrypt and redirects to https |
| volume `asb-data` | Everything the broker keeps: `store.enc` (your credentials, encrypted), `store_key`, the audit log, enrolled clients, Web Push keys. **This is the one to back up** |
| volume `asb-proxy` | The password's hash (argon2id, never the password), the proxy secret and Caddy's certificates. All of it can be made again |

Settings, in `.env` next to `compose.yaml` (or the environment); restart with `docker compose up -d` after a change:

| Variable | Default | |
|---|---|---|
| `ASB_HOST` | `localhost` | The host name or IPv4 address you open in a browser. The approval site checks it: use the same name everywhere |
| `ASB_TLS` | automatic | `public` (Let's Encrypt) or `internal` (Caddy's own CA), to override the choice described below |
| `ASB_HTTPS_PORT` | `443` | Host port of the approval site |
| `ASB_API_PORT` | `8443` | Host port of the client API |
| `ASB_HTTP_PORT` | `80` | Host port for Let's Encrypt's HTTP check and the redirect |
| `ASB_IMAGE` | `ghcr.io/rgregg/agent-secret-broker:stable` | The broker image; pin a release with `:X.Y.Z` |
| `ASB_ADMIN_USER` | `admin` | The approver's user name; read by `setup` only |
| `ASB_SUBNET`, `ASB_PROXY_IP` | `172.31.240.0/24`, `172.31.240.10` | The quick start's own Docker network and the proxy's fixed address on it. The broker believes `X-Forwarded-For` from that address only, so its per-machine limits, enrollment cards and audit log show each real client. Change both together, and only if that range is already in use on this host |
| `ASB_RELAY_URL` | unset | Reserved for the push relay (`relay.agentsecretbroker.com`) that the App Store app will use. Leave it unset: the broker does not have the relay transport yet |

Other broker settings (all of [config.example.json](../deploy/config.example.json)) go in an optional
`/data/config.json`, merged over what the quick start sets; `docker compose run --rm broker config` prints the
result (file paths, no secrets). For example, to make requests wait ten minutes:

    docker compose run --rm --entrypoint sh broker -c 'echo "{\"ttl_seconds\": 600}" > /data/config.json'
    docker compose restart broker

## HTTPS

Credential values cross the client API, and the approval site is where you say yes, so both are HTTPS only. Caddy
picks the certificate from `ASB_HOST`:

- **A public DNS name** (`asb.example.com`): a Let's Encrypt certificate, renewed by Caddy. The name must resolve to
  this host and ports 80 and 443 must reach it from the internet while the certificate is issued and renewed (a
  port forward on your router). This is the setup where everything works: browsers, Web Push and `asb` on
  every machine (the iPhone and Mac apps too, once QR pairing lands; see the end of this page). Read "Exposing it"
  first.
- **`localhost`, an IP address, or a private name** (no dot, or ending in `.lan`, `.local`, `.home`,
  `.home.arpa`, `.internal`, `.test`, or a Tailscale `.ts.net` name): Caddy's own certificate authority, made on first start. Browsers warn until
  you trust its root certificate:

      docker compose exec proxy cat /proxy/caddy/pki/authorities/local/root.crt > asb-root.crt

  and import `asb-root.crt` into your system's or browser's trusted roots. **`asb` does not use the system's trust
  store yet**, so on other machines it cannot reach `https://ASB_HOST:8443` with this certificate. Until it can pin
  the broker's certificate (planned), use `asb` on the Docker host itself (`--url http://127.0.0.1:8800`), or from
  another machine through an SSH tunnel (`ssh -N -L 8800:127.0.0.1:8800 docker-host`, then
  `asb enroll --url http://127.0.0.1:8800`), or use a public name.
- **Your own reverse proxy** (Traefik, nginx, Nginx Proxy Manager, a Cloudflare Tunnel) instead of the bundled one:
  use the full [setup](setup.md). It must sign you in and send your user name in a header, and the approval port
  (8801) must reach nothing but that proxy.

Over Tailscale, set `ASB_HOST` to the Docker host's tailnet address or MagicDNS name (`host.tailnet-name.ts.net`).
Those resolve only inside the tailnet, so the quick start uses the internal certificate above for them (it cannot
get a Let's Encrypt one, and Tailscale's own `.ts.net` certificates need the Tailscale daemon, which Caddy here does
not talk to).

## Exposing it

> **Warning.** The approval site releases your credentials to whoever signs in. On the internet it is attacked
> like any other login page. Keep it on your LAN or a VPN (Tailscale) if you can.

If you do publish it:

- Publish only what the proxy serves (80, 443, 8443). Never publish 8801, and keep `127.0.0.1:` on 8800.
- The password `setup` makes is about 99 bits of randomness; keep that one (there is no way to choose a weaker one),
  and reset it if it may have leaked. Basic sign-in has no lockout, so its strength is the protection.
- Each sign-in attempt makes Caddy compute a deliberately slow, memory-hard hash (about 46 MiB). A flood of bad
  attempts cannot take the whole host: the proxy is limited to 256 MB and restarts, but the site is unavailable
  meanwhile. A VPN or a firewall rule in front avoids this.
- Consider not exposing the client API (8443) at all: agents on your LAN or tailnet reach it directly.
- An agent's machine key only lets it *ask*: every use still needs your approval (or a rule you made).

## Health check

The image checks itself: `GET /healthz` on loopback every 30 seconds (`ok`, or `503 stuck` if the broker hangs, in
which case its watchdog restarts it). `docker compose ps` shows `healthy`. From an enrolled machine, `asb status`
shows the version, the backend (`local ok`) and the catalog.

## Upgrades

`stable` follows the newest release. To upgrade:

    docker compose pull && docker compose up -d
    asb status        # version and backend ok

To stay on one release, set `ASB_IMAGE=ghcr.io/rgregg/agent-secret-broker:X.Y.Z` in `.env` and change it when you
want to move; read the [changelog](../CHANGELOG.md) first. The data in `asb-data` carries over; a downgrade is not
guaranteed to read data a newer release wrote, so back up before upgrading.

## Backup and restore

Back up the `asb-data` volume. It holds the store **and** its key, so treat the backup like the store itself
(encrypt it, keep it off the same disk). With the stack stopped, so the files are consistent:

    docker compose stop broker
    (umask 077 && docker run --rm -v asb_asb-data:/data:ro alpine tar -czf - -C /data . > asb-data.tgz)
    docker compose start broker

The archive is written by your own shell, so it is yours and mode 600 (`umask 077`): anyone who can read it can open
every credential in it.

(`asb_` is the Compose project name from `compose.yaml`.) To restore onto a fresh install, before `setup`:

    docker compose create broker              # makes the (empty) volumes, labelled as Compose expects
    docker run --rm -i -v asb_asb-data:/data alpine sh -c 'tar -xzf - -C /data && chown -R 65534:65534 /data && chmod 700 /data' < asb-data.tgz
    docker compose run --rm broker setup      # finds the store, changes nothing, remakes the proxy files
    docker compose run --rm broker reset-password
    docker compose up -d

With only `store.enc` and the recovery key (no `store_key`), use `python -m secret_broker.localstore change-key`
with the recovery key to set a new key ([reference.md](reference.md#admin-cli-python--m-secret_brokerlocalstore)).

The store and its key share one volume to keep the quick start simple. For more separation, keep the key elsewhere
(a Docker secret or another volume) and point `backend.key_source` at it in `/data/config.json`
([setup.md](setup.md#alternative-no-vault-the-encrypted-local-store)).

## What is still to come

The quick start is the first step of [the App Store plan](proposals/app-store-release.md#7-onboarding). Still to
build, and where it will show up here:

- **Pairing the iPhone and Mac apps with a QR code** (plan section 4.2). `setup` will print the pairing QR and the
  approval site will show it. Today the apps sign in with your own OIDC provider (`approver_api`, see
  [reference.md](reference.md)), which the quick start does not configure.
- **Push through the relay** (plan section 3): `ASB_RELAY_URL` is reserved for it, and the quick start will turn it
  on by default once the broker has the `relay` transport.
- **Built-in sign-in** approved from the paired app (plan section 4.4), replacing the password.
- **`asb` pinning a self-signed broker** (plan section 7.1), so the internal certificate works from every machine.
- **A Home Assistant add-on** (plan section 7.2), see below.

### Home Assistant add-on: what it needs

The same image, wrapped as an add-on. What it takes beyond this quick start:

- **Sign-in through ingress** instead of Caddy: Home Assistant signs the user in and sends `X-Remote-User-Name`, so
  the add-on sets `identity_header` to that and `approval_trusted_peers` to the Supervisor's ingress address
  (`172.30.32.2/32`), with no proxy secret.
- **The approval site under a path prefix.** Ingress serves it at `/api/hassio_ingress/<token>/` (in
  `X-Ingress-Path`). The site uses root-relative links and checks `Origin` against `approve_base_url`; it needs links
  built from `X-Ingress-Path` (or relative ones) and the Home Assistant origin accepted for its CSRF checks.
- **Data in the add-on's `/data`**, which Home Assistant backs up with the add-on; the store key generated there by
  the same `setup` logic (`ASB_DATA_DIR`), or given in the add-on's options.
- **The client API on a published port** (8800) for agents, with TLS from Home Assistant's certificate or the
  pinning above.
- An add-on repository (`config.yaml` per add-on, an icon, the multi-arch image this quick start already publishes)
  and the pairing QR on the add-on's page once pairing exists.
