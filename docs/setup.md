# Setting up the broker

This page takes you from nothing to a running broker with one working
credential. About 30 minutes if you already have a vault and an SSO proxy.
How the pieces behave in detail is in [reference.md](reference.md); installing
the command line for agents is in [cli.md](cli.md).

## What you need

| Piece | Why | Examples |
|---|---|---|
| A **vault** (or the built-in encrypted file) | Holds the credentials. The store *is* the catalog: no separate list. | Bitwarden, a self-hosted Vaultwarden, or the [local encrypted store](#alternative-no-vault-the-encrypted-local-store) |
| An **SSO proxy** in front of the approval page | Proves it is you tapping Approve | authentik proxy outpost, oauth2-proxy, Authelia, Cloudflare Access |
| A **notification path** | Tells you a request is waiting | Web Push (built in), Home Assistant, Telegram |
| A host with **Docker** | Runs the broker | any small VM |
| TLS in front of both URLs | Credential values cross the client API | your reverse proxy |

The broker publishes two ports. Treat them very differently:

- **8800, client API.** The CLI talks to it with a client key. The key only lets
  a process *create requests*, which still need your approval.
- **8801, approval web app.** It trusts the username your SSO proxy puts in a
  header. **Never publish it directly**: only the proxy may reach it.

## Choosing a backend

The broker keeps its credentials in a **backend**, chosen by `backend.type`. The
rest of the broker behaves the same either way.

| | `bw` (Bitwarden / Vaultwarden) | `local` (encrypted file) |
|---|---|---|
| Needs | A vault account, an organization and collection, an API key, the `bw` CLI (in the image) | Nothing but a file and a key |
| Edit credentials | In the vault's own apps and web UI, plus `asb store` / `asb update` | `python -m secret_broker.localstore` plus `asb store` / `asb update` |
| Sync, sharing, mobile apps, vault audit trail | Yes (the vault's) | No: one file on the broker host |
| Key to protect | The vault master password and API key | The store key (a file or an environment variable) |
| Failure modes | Vault server down, rate limits, `bw` quirks | A lost key is unrecoverable (keep the recovery key) |

Pick `bw` when you already run a vault or want your credentials usable from other
devices. Pick `local` for a small self-contained install or to remove the vault
as a dependency. You can move from one to the other later (see
[Moving from Bitwarden to the local store](#moving-from-bitwarden-to-the-local-store)).
The steps below describe `bw`; the local store has its own quick start after step 7.

## 1. Prepare the vault

1. Create (or reuse) a vault account for the broker, for example
   `broker@example.com`.
2. Create an **organization** and a **collection** for broker-managed
   credentials (for example org `Agents`, collection `Agent Secrets`). Give the
   broker's account **Can edit** on that collection only. It must be able to
   write so `asb store` and `asb update` work.
3. In that account's settings, create an **API key** (client id and client
   secret). Choose a **master password** for the account.

Only that collection is visible to the broker: every login and secure note in it
becomes a credential (see "The vault is the catalog" in [reference.md](reference.md)).

**Prefer the account's own vault?** Skip the organization and collection, and set
`"personal": true` in `backend` instead (it cannot be combined with `organization` or
`collection`). New items are then created in the broker account's personal vault, shared
with nobody, and every login and secure note in that personal vault becomes a credential.
Items in organizations the account belongs to are not adopted. Items that already exist in
a collection are not moved: copy them across in the vault app.

## 2. Lay out the stack

On the Docker host:

    mkdir -p /opt/stacks/asb/{data,bw,secrets} && cd /opt/stacks/asb
    cp /path/to/repo/deploy/compose.yaml .

    # files the container reads (mode 600, owned by uid 65534 = nobody)
    printf '%s' 'THE-MASTER-PASSWORD'  > secrets/bw_master_password
    head -c 32 /dev/urandom | base64   > secrets/client_key       # the CLI's key
    printf 'BW_CLIENTID=user.xxxx\nBW_CLIENTSECRET=yyyy\n' > secrets/broker.env
    chown -R 65534:65534 data bw secrets && chmod 600 secrets/* && chmod 700 bw

`data/` holds the audit log and push subscriptions, `bw/` the vault CLI's device
identity. Keep both on a persistent volume (see the compose file for why).

## 3. Configure

Settings are a JSON object in the `BROKER_CONFIG` environment variable of
`compose.yaml` (or a file passed with `--config`; the variable wins). Start from
`deploy/config.example.json`. The ones you must set:

| Key | Meaning |
|---|---|
| `backend` | `{"type": "bw", "server_url": "https://vault.example.com", "master_password_file": "/run/secrets/bw_master_password", "organization": "Agents", "collection": "Agent Secrets", "serve": true}` |
| `client_key_file` | The key the CLI sends (`/run/secrets/client_key`) |
| `approve_base_url` | The exact public URL of the approval site, for example `https://asb.example.com`. Also used for the link in notifications and for CSRF checks |
| `approve_extra_origins` | Optional. Up to 4 more origins the approval site is reached under (`https://host[:port]`, no path or wildcard). Origin checks accept these as well as `approve_base_url`; links and push stay on `approve_base_url` |
| `allowed_user` | The SSO username that may approve |
| `identity_header` | Header your proxy sets with that username (for example `X-authentik-username`, `X-Forwarded-User`) |
| `approval_trusted_peers` and/or `approval_proxy_secret_file` | **Set at least one**, or the approval listener answers 403 to everyone. CIDR of the proxy's network, for example `["172.23.0.0/16"]`, and/or a file with a shared token the proxy adds as `X-ASB-Proxy-Secret`. Loopback and the broker's own addresses are never trusted. See "Upgrading" below |
| `notify` | One or more transports, see step 5 |

Useful optional keys: `risk.auto_approve_max` (`low`, the default, is
recommended: an always-allowed secret (and an Always standing approval made on a low-risk
request) is released unprompted only for low-risk requests; an Always you choose on a
higher-rated request covers up to that rating; `none` turns auto-approval off, `high` lets every risk level through
and fails open when the analysis model is down; see the reference),
`risk.auto_modes` (default `["http", "env"]`: which request types an
`approval: allow` secret auto-approves; `["http"]` keeps run-with-secret
(`NAME -- command`) prompting),
`summary` (a one-line AI summary of each request via OpenRouter, marked
unverified; prefer `"api_key_secret": {"name": "<credential>", "var": "<VARIABLE>"}`, which
reads the OpenRouter key from the broker's own vault, over `api_key_file`, which needs the key
copied to a host file. Add the key as an ordinary credential (the broker then refuses to hand it to any agent and hides it from `asb list`),
and rotate it by editing the vault item: the broker picks it up within `api_key_ttl_s`,
default 5 minutes, with no restart; see the reference), `ttl_seconds` (how long a request waits, default 300),
`audit_log`, `timed_grants` ("Automatically approve... 5/15/30 min" chips on the approval
card; on by default, tune or turn off with `{"enabled": false}`, see the
reference), `request_details` (headers and body shown on the approval card, kept 7 days for
the history pop-over in a separate file next to the audit log; credential-like headers
that are not `{{PLACEHOLDERS}}` are masked; see the reference). All keys are in
`deploy/config.example.json`.

Optional: large downloads (`asb http ... -o FILE`). Without this block the defaults apply, so there is nothing to
configure unless a limit needs to change:

```json
"downloads": {"max_bytes": 268435456, "ticket_ttl_s": 60}
```

`max_bytes` (1,048,576 to 4,294,967,296; default 256 MB) is the most one download may relay: a longer one is cut and
the agent sees `too_large`. `ticket_ttl_s` (10 to 600; default 60) is how long the agent has, after approval, to start
the transfer. A bad value stops the broker at startup, naming the field. The relay holds only a few 64 KiB chunks per
download, so a large `max_bytes` does not raise the broker's memory. If a reverse proxy sits in front of the client API
it must pass chunked responses through unbuffered and propagate an upstream that closes early (Caddy does). See
[Responses](reference.md#downloads-asb-http--o-file).

Leave `serve: true` in the `backend` block: the broker then keeps one long-lived
vault session and cannot trip the vault's login rate limit.

## 4. Put the SSO proxy and TLS in place

- Route `https://asb.example.com` (your `approve_base_url`) through your SSO
  proxy to the broker's port **8801**. The proxy must forward the authenticated
  username in `identity_header`. `deploy/compose.yaml` shows an authentik proxy
  outpost; any proxy that does the same works.
- Route a second hostname, for example `https://asb-api.example.com`, to port
  **8800**. This is the URL agents use. It carries credential values, so it must
  be TLS. It does not go through SSO (the client key protects it); you may
  restrict it to your own networks.
- Do not publish 8801 anywhere else.

Exposing the approval site under a second name (for example publicly through a tunnel while
the LAN name keeps working): make the public name `approve_base_url` and list the other as
`approve_extra_origins`, e.g. `"approve_extra_origins": ["https://asb-lan.example.com"]`.
When an authentik proxy outpost fronts the public name, its `external_host` must equal that
public origin exactly (scheme and host), or the outpost's redirects and the browser's
`Origin` will not match. Expose only the approval site (8801) this way, never the client API
(8800). The extra name must also reach the broker through a proxy that sets `identity_header`.

## 5. Choose how you get notified

Add transports under `notify`; a request counts as delivered if any one works.

- **Web Push** (no extra service): `{"type": "webpush"}`. Open the approval site,
  go to **Settings**, click **Enable on this device**. Works with the browser
  running and no tab open. Chrome tip: allow it to keep running in the
  background. Safari on iOS needs the site added to the home screen first.
- **Home Assistant** (mobile push): `{"type": "ticker", "ha_url": "...", "ha_token_file": "...", "category": "general"}`
  (needs the Ticker integration).
- **Telegram**: `{"type": "telegram", "bot_token_file": "...", "chat_id": "..."}`. Add
  `"allowed_users": [<your numeric Telegram user id>]` to approve or deny from the chat with
  buttons (to find your id, message the bot and read `message.from.id` from
  `https://api.telegram.org/bot<token>/getUpdates` before the broker starts polling). The broker polls Telegram for button taps, so it needs
  outbound access to api.telegram.org and the bot must not have a webhook set. Whoever
  controls that Telegram account can approve; see "Telegram action buttons" in the reference.

While you have an approval page open and visible, notifications are held back and sent only
if you leave or after 60 s (`notify_presence`; see the reference). To always send immediately
set `"notify_presence": {"enabled": false}`; to never send as a fallback set `"fallback_s": null`.

Use Web Push *and* a second transport (Home Assistant or Telegram) if you can: a browser that is fully quit
cannot receive a push until it starts again.

### Using it as an iOS home-screen app

Open the site in Safari, choose Share, then **Add to Home Screen**. It then runs full screen with the
broker's icon, with an opaque status bar and a header that sits below it. Because the app has no address bar
or reload button, the header shows a small refresh button in this mode.

- **First launch.** The app opens `/`; your SSO proxy redirects to its login page, and after sign-in
  you are returned to the Requests page. Whether iOS keeps that login inside the app window or hands it
  to an in-app browser sheet depends on the identity provider's origin and the iOS version, and has not
  been verified on a device here. If sign-in appears to finish but the app still shows the login or an
  error, close the sheet and tap the refresh button.
- **Session lifetime** is set by your SSO provider (for authentik, the session or token validity of the
  provider), not by the broker. When it ends while the app is open, the page notices at its next poll, shows
  "Your session expired. Sign in again." with a button, and stops polling until you sign in. After the app has
  been in the background for more than 5 minutes it checks on return and, if signed out, reloads itself once
  (at most once per minute) to start the login; if a menu or confirm step is open it shows the banner
  instead.
- **Notification taps** open `/` in the app, which goes through the same sign-in when the session has expired.
  If the app or tab is already open, the tap focuses it and the page reloads itself to sign in (when it is signed
  out, or the tap's own poll finds it is), so the request shows once you are back instead of a banner. A signed-out
  tab you return to also starts the sign-in at once (at most once a minute; not with a menu or dialog open).
  The page already polls every few seconds, so a provider with a sliding session keeps it alive while the page
  is open; one with a fixed lifetime still ends it, and the page cannot extend that.
  Approve and Deny buttons on the notification need a live session; when it has expired the follow-up says
  "Could not approve - tap to review".
- **Limits.** The page cannot refresh the SSO session itself, cannot control how iOS presents the login (in the
  app window or a sheet), and cannot tell a login redirect from a blocked identity provider; in the latter case
  you will see the provider's own error page and can use the refresh button once it is back. The web app
  manifest `scope` and `start_url` are `/`; a login on another origin leaves that scope, which is
  normal for SSO.

### Optional: approve from a Mac or a Linux desktop

The macOS approver app is a menu bar app that signs in through your OpenID Connect identity provider
and shows pending requests with banners and Approve/Deny buttons. Anything running as you on the Mac where the approver app is signed in can act as the app and approve requests. Set `allowed_user` and an `approver_api` block
(see "Approver app API" in the [reference](reference.md#approver-app-api-approver_api)), and read its Security notes first.
Each release has the signed app as `ASBApprover-macos.zip`; installing it: [install.md](install.md#4-asbapprover-the-macos-approver-app-optional).
The identity-provider client it needs, building it yourself, and a checklist to try it: [macos/ASBApprover/README.md](../macos/ASBApprover/README.md).

The Linux approver app does the same as a GNOME tray app (Ubuntu 24.04 or later), with the same broker config and
identity-provider client. Each release is also an apt repository for it; installing it:
[install.md](install.md#5-asb-approver-for-linux-optional). Its guide: [crates/asb-approver/README.md](../crates/asb-approver/README.md).

## 6. Start it and check

    docker compose up -d
    docker compose logs broker      # expect: secret-broker listening

Open the approval site. You should be sent through SSO and land on **Requests**
with "Nothing is waiting for approval". If you get a 403 your proxy is not in
`approval_trusted_peers`, or the username does not match `allowed_user`.

### Upgrading: who the approval listener trusts, and where the broker may connect

Defaults changed for security (see the reference, "Security notes"). Check them before you upgrade.

1. **The approval listener fails closed.** It believes the identity header, so it must only hear
   from your SSO proxy. It now answers 403 to every request unless you configure at least one of:
   * `approval_trusted_peers`: the proxy's CIDR(s). May include `100.64.0.0/10` (Tailscale) or any other space.
   * `approval_proxy_secret_file`: a file holding a long random token (`openssl rand -hex 32`) that your
     proxy adds to every request in the header `X-ASB-Proxy-Secret` (change the name with
     `approval_proxy_secret_header`). Every approval-listener request must carry it. With a peer list also set
     the request must pass both; with only the secret, any peer except loopback and the broker's own
     addresses is accepted if the secret is right.
   * or, explicitly, `"approval_trust_any_peer": true` (the old behaviour; a loud warning at every start).
   Loopback and the broker's own addresses are never trusted, whatever you list. With none of these set the
   broker still starts and logs a `config_error` / ERROR line ("approval listener is CLOSED").
   **Do not list `172.16.0.0/12` or `10.0.0.0/8`**: they trust every container and VM in the range (an agent's own
   VM included). List the proxy's own address or its subnet (`deploy/compose.yaml` pins the outpost to a fixed
   address on a fixed subnet for that reason); a startup WARNING fires for any entry broader than /24 (IPv4) or /64
   (IPv6). If `approval_proxy_secret_file` is set but unreadable, empty, too short, a directory or a placeholder,
   the approval listener refuses every request (a configured secret is never skipped, even with
   `approval_trusted_peers` or `approval_trust_any_peer` set) and a `config_error` explains why.
   A secret alone is the strongest simple setup if the proxy can add a header; a peer list alone trusts
   every host in the CIDR (including an agent's VM if it is in it); use both when you can. The Docker bridge
   gateway is **not** trusted unless you list it.

   *Authentik* (checked against the Authentik docs, "Custom headers"): in the proxy provider's scope, add a
   **scope mapping** (Customization, Property Mappings) whose expression is

        return {"ak_proxy": {"user_attributes": {"additionalHeaders": {"X-ASB-Proxy-Secret": "<the token>"}}}}

   then select it under the provider's **Additional scopes**. (Static headers can also be set as the
   `additionalHeaders` attribute of a group or user: `additionalHeaders: {X-ASB-Proxy-Secret: <token>}`;
   a property mapping's value wins over the attribute.) Not verified here: that the outpost adds the header
   to every path including its own error pages, and that no Authentik user can edit the attribute for
   themselves; restrict who may edit user and group attributes. Test with `curl -i` through the proxy
   and directly (the direct call must be 403). For any other proxy: a plain `proxy_set_header` /
   `RequestHeader set` of the same header.

   *nginx proxy manager (or any reverse proxy) as the simplest alternative:* add the header there instead of in
   Authentik, in the proxy host's Advanced tab: `proxy_set_header X-ASB-Proxy-Secret "<the token>";` (it sets the
   header on the request it forwards to the outpost). Not verified here: that the outpost passes an inbound
   `X-ASB-Proxy-Secret` header through to the upstream broker unchanged on every path (test with a request that
   carries the wrong value and one that carries none: both must give 403 from the broker). Also: Authentik user and
   group attributes (the `additionalHeaders` method) can be edited by anyone who may edit those objects, so a scope
   mapping on the provider (admin-only) is the safer Authentik route, and the shared secret is only as private as
   the people who can read the provider/proxy configuration.

   Example live migration: put the proxy's address in `approval_trusted_peers` (for example
   `["172.23.0.0/16"]`, or `["100.64.0.0/10"]` for a Tailscale proxy), create the secret file, mount it in
   `compose.yaml`, set `"approval_proxy_secret_file": "/run/secrets/approval_proxy_secret"`, add the header in
   the proxy, restart, open the approval site and the History page, and check `docker compose logs broker`
   for no `config_error` lines.
   `approval_trusted_proxies` is set in `deploy/compose.yaml` and `deploy/config.example.json` to the outpost's fixed
   address (add your NPM address if it also sits in front of the approval site).
2. **Real client addresses behind a reverse proxy.** There are two separate settings. `trusted_proxies` applies ONLY to
   the client API (port 8800): if every client request reaches the broker from your reverse proxy (for example nginx
   proxy manager at 10.0.0.100), set `"trusted_proxies": ["10.0.0.100/32"]`. `approval_trusted_proxies` applies ONLY
   to the approval listener, for the address it logs: set it to the SSO proxy (for example the outpost, `["172.30.50.10/32"]`),
   which is the peer there. Neither feeds a trust decision. From those peers only, the effective client address for the audit log, per-source rate limits and caps
   (enrollment, auth failures, plan submits, presence), and the "from ..." shown on enrollment cards is taken
   from `X-Forwarded-For`, walking from the right past other trusted proxies and taking the first
   untrusted hop (a missing or malformed header means the proxy's own address). It never decides trust:
   `approval_trusted_peers`, the proxy secret, the destination guard and the egress marker use the real
   socket peer. Loopback and the broker's own addresses are ignored here too. The same trusted peers
   may also set `X-Forwarded-Proto: https` so the CSRF cookie gets the Secure flag.
   **WARNING: check what peer address the broker really sees before you rely on `trusted_proxies` as a gate.**
   Docker's userland proxy and bridge NAT can rewrite the source of a published port to the bridge gateway
   (for example 172.30.50.1), so the proxy would appear as the gateway and the gate would answer 403 to everyone.
   The broker logs the socket peer of the first 20 client API requests as `client_peer_observed` events (and INFO log
   lines) with `gated` and `in_trusted_proxies`: send a few requests through the proxy FIRST (or start with
   `client_api_allow_direct: true`), read which address appears, and list that one.
   **Setting `trusted_proxies` also closes the client API (port 8800) to everyone else.** Connections whose
   real socket peer is not in `trusted_proxies` get `403 forbidden` before authentication and before the
   unauthenticated enrollment endpoints, and a rate-limited operator-only `client_peer_refused` audit event
   names the peer; `X-Forwarded-For` is never consulted for this. So everything must reach the client API through
   the proxy: otherwise list the address in `trusted_proxies`, or set `"client_api_allow_direct": true` (a startup
   WARNING says direct clients bypass the proxy). The approval listener is not affected (it has its own rule).
   **Before you set it, verify that the proxy is NOT on the broker host** (a proxy on loopback or on the broker's own
   address is ignored, so it would be locked out; the broker warns loudly at start), that the address the broker
   sees is the proxy's and not a Docker bridge gateway (check the `peer` field of the audit log first; the broker warns
   when a listed range contains the likely gateway), and that **Home Assistant and every `asb` client go through the
   proxy** (the `/v1/hooks/ha/decide` hook is part of the client API: it needs the proxy, or
   `client_api_allow_direct`). At start the broker logs an INFO line saying which routes are proxy-only. It also warns
   for listed ranges broader than /29 (IPv4) or /64 (IPv6). IPv6 clients count as their /64 for every per-source limit.
   `GET /healthz` returns `ok` to loopback and the container's own address only, for a container healthcheck
   (see `deploy/compose.yaml`); it returns 503 `stuck` while the watchdog sees the broker hung (see
   "Watchdog" in `docs/reference.md`). Also restrict the published port at the host firewall to the proxy's address:
   published Docker ports and source NAT can change the peer address the broker sees (a request that looks like
   it comes from the Docker gateway), and the firewall does not depend on that.
3. **Destinations.** The broker refuses to connect to loopback, link-local (including 169.254.169.254),
   unspecified and multicast addresses, to any address of its own interfaces, to cloud metadata addresses,
   and to its own listener ports on private addresses; it connects to the address it validated. LAN
   addresses (10/8, 172.16/12, 192.168/16, 100.64/10) keep working. If the listener ports are published as
   *Migration aid for existing catalogs:* credentials whose `allowed_hosts` are bare IP literals used on non-default
   ports (for example `10.0.1.175` for InfluxDB on :8086, `10.0.1.5` for Proxmox on :8006, `100.96.41.13` for Komodo
   on :9120, `10.0.0.100` for NPM on :81) stop working until each entry says `host:port`. If you cannot edit the vault
   metadata at once, set `"ip_literal_any_port": true`: bare IP-literal entries of **human-managed** catalog entries
   match any port again. Credentials created or updated through store / credential requests (they carry a `created`
   stamp) never get this and still need `host:port`; loopback, the broker's own addresses, its own listener ports and
   `own_ports` stay refused. A startup WARNING reminds you to migrate `allowed_hosts` to `host:port` and remove the flag.
   If the listener ports are published as
   other host ports (for example `9801:8801`), add them as `"own_ports": [9801, 9800]` so a call to
   `lan-host:9801` is refused. A credential whose `allowed_hosts` names `localhost`, a loopback or
   link-local address, or one of the broker's own addresses loses that host at load (a
   `dest_guard_config_error` is logged); credentials created through requests cannot name them, nor dotless
   names. An IP-literal destination on a port other than 80 or 443 needs an explicit `host:port` entry in
   `allowed_hosts` (`"allowed_hosts": ["10.0.0.5:8080"]`). Optional `destination_deny_cidrs` adds ranges of your
   own. No outbound call uses an HTTP proxy from the environment any more, and the broker's own clients
   (notifications, model calls, the local vault CLI) ignore `HTTP_PROXY` too.

## 7. Add a first credential and try it

Either from a Bitwarden client: put a Login or Secure Note in the broker's
collection (copying an existing item works). It appears in `asb list` within a
minute, with variables named after the item (for a login named `Grafana`:
`GRAFANA_USERNAME`, `GRAFANA_PASSWORD`) and hosts taken from its URLs. To choose
the names and hosts yourself, add a custom text field `broker`:
`{"allowed_hosts": ["grafana.example.com"], "vars": {"GRAFANA_TOKEN": {"field": "auto"}}}`

or from the CLI once it is installed (see [cli.md](cli.md)):

    printf '%s' "$TOKEN" | asb store grafana --hosts grafana.example.com

Then request it:

    asb http grafana GET https://grafana.example.com/api/health \
        -H 'Authorization: Bearer {{GRAFANA_TOKEN}}'

You are notified; approve; the call returns.

### Optional: tie an SSH key to servers

An SSH key (`asb store NAME --ssh`) can say which servers it may log in to. The
easiest way is the **SSH host policy** card on the key's **Policies** page (open the credential, then its Policies tab): paste
lines from `~/.ssh/known_hosts` into Known hosts, list the allowed names or `SHA256:`
fingerprints in Allowed hosts (empty means no enforcement), and save. After saving the
card shows each line's fingerprint and warns about entries that can never match. The
server asks for an extra tick before it lowers enforcement or saves a list that would
lock the key out, and the change applies to the next signature. The same policy is
stored in the key item's `broker` field in the vault, so you can also edit it there:

    "ssh_hosts": {"known_hosts": ["web.example.com ssh-ed25519 AAAA..."],
                  "allowed_hosts": ["web.example.com"]}

`known_hosts` lines (plain format, from `ssh-keyscan` or `~/.ssh/known_hosts`;
hashed entries are ignored) give host key fingerprints their names on the approval
card. `allowed_hosts` (names from those lines, or `SHA256:` fingerprints) makes the
broker refuse any signature that is not proved to be for one of them. The proof is
OpenSSH's session-bind (client OpenSSH 8.9 or newer; git over ssh uses it too) or
host-bound public key auth (OpenSSH 8.9+ on both ends), so older clients, plain
`publickey` logins and commit signing are refused for such a key. Agent forwarding is
refused unless you add `"allow_forwarded": true`. Without
`allowed_hosts` the approval card still shows the verified server when OpenSSH
sends it. Details and limits: [reference.md](reference.md#ssh-keys-the-broker-signs-the-key-never-leaves).

### Optional: always allow one server for an SSH key

To stop being asked for a machine the key uses all day, approve one of its logins
with **Always: this host** (in the "Automatically approve..." row of the card, with a
confirm step and an optional 30 or 90 day expiry). From then on, logins with that key
to that server (identified by its verified host key, not by name) as that account are
signed without a prompt, at any `risk.auto_approve_max`. Other servers, other accounts
and anything the broker cannot verify (old OpenSSH, forwarded agents, commit signing)
still ask. You can list, add and revoke these rules on the key's **Policies** page under
"SSH host rules"; they are stored in the key's vault item (`ssh_rules`). They are never
visible to agents, and a rule cannot override `allowed_hosts`. See
[reference.md](reference.md#standing-per-host-rules-ssh_rules).

## Optional: remote commands over SSH (`asb exec`)

If agents should run commands on your hosts through the broker (instead of `asb ssh-agent`, where every login is a tap),
turn on the `exec` block and pin each host on the key. The broker image includes the OpenSSH client; it still runs as `nobody`
and needs a network route to each host.

1. Store the key (`asb store deploy --ssh < ~/.ssh/id_ed25519`) and, in its **Policies** page, set the SSH host policy: the
   host's name under allowed hosts **and** its `known_hosts` line (`ssh-keyscan -t ed25519 nas.example.com`).
2. Enable it for the clients that may use it (ids from the Clients tab):

       "exec": {"enabled": true, "clients": ["c-1a2b3c4d"]}

3. Add rules for the commands you want without a tap (the key's Policies page, or `auto_approve` in the configuration), for
   example host `nas.example.com`, account `ryan`, words `systemctl status`. Everything else asks you on your phone, with the
   exact command on the card.
   You do not have to pin every host first: a host or port the key does not pin, or whose key changed, asks you with the
   server's fingerprint on the card (compare it with the host) and a "remember" button that pins it (see
   [reference.md](reference.md#unpinned-and-changed-hosts)). (On a key with no allowed hosts list, remember writes only the `known_hosts` line.)
4. Once a host works this way, set the key's **Agent signing** to `ask` or `off` so the path that cannot be vetted is closed.

Details, limits and the audit trail: [reference.md](reference.md#remote-commands-request-mode-exec).

## Alternative: no vault, the encrypted local store

Skip steps 1 and the vault parts of 2 and 3. The credentials live in one
AES-256-GCM encrypted file; the key comes from a file or an environment variable.

1. **Create the key and the store** on the broker host, as the user that will run
   the broker (or a user that can then hand the files to it):

        mkdir -p /opt/stacks/asb/{data,secrets} && cd /opt/stacks/asb
        python -m secret_broker.localstore init \
            --store data/store.enc --key-file secrets/store_key --generate-key

   This writes a random key to `secrets/store_key` (mode 600), creates
   `data/store.enc` (mode 600) and prints a **recovery key once**. Store the
   recovery key offline (a password manager, a safe): if both the key and the
   recovery key are lost the store cannot be opened, by design. Use
   `--no-recovery` to skip it, or give your own passphrase in the key file
   instead of `--generate-key` (a passphrase goes through scrypt).
2. **Add a credential** (the value comes from stdin or a hidden prompt, never
   from the command line):

        python -m secret_broker.localstore add "Example token" \
            --store data/store.enc --key-file secrets/store_key
        python -m secret_broker.localstore list \
            --store data/store.enc --key-file secrets/store_key

   Without `broker` metadata the item is adopted with safe defaults and
   `approval: prompt`; `--meta FILE` or `set-meta` sets hosts, variables and policy.
   Existing `.env` files import with `import-env FILE`; delete the file afterwards.
3. **Configure the broker** (instead of the `bw` backend block):

        "backend": {"type": "local", "path": "/data/store.enc",
                    "key_source": {"type": "file", "path": "/run/secrets/store_key"},
                    "idle_timeout": 300}

   Mount `data/` (read-write, the broker writes the store and keeps a `.bak`) and
   mount `secrets/store_key` as a secret. `{"type": "env", "name": "BROKER_STORE_KEY"}`
   also works but is visible in `docker inspect` and `/proc`; prefer the file.
   Steps 4 to 7 are unchanged.

**Threat model.** Encryption at rest protects against a stolen disk, a leaked
backup or snapshot, and other local users reading the file. It does not protect
against anything that can read both the store and the key while the broker runs.
Run the broker as its own user or container, mount the store and the key only
into it, keep them on different volumes where you can, and keep the agent's
account away from both. If the key is wrong or missing the broker still starts
(catalog empty, requests fail with a clear error, `store_unlock_failed` audited)
and recovers on the next refresh once the key is fixed.

Before relying on it, run the end-to-end rehearsal (`tools/rehearse_local_backend.py`,
[rehearsal.md](rehearsal.md)): it drives a throwaway broker on a scratch store through
requests, restarts, key changes, corruption and Docker.

Other administration (`show`, `set-meta`, `delete`, `change-key`, `rotate-dek`,
`export-names`) is in [reference.md](reference.md#admin-cli-python--m-secret_brokerlocalstore).

## Moving from Bitwarden to the local store

A copy, not a cutover: nothing is deleted in the vault, so `bw` stays your
fallback. Do this when you can afford a short restart.

1. `init` a store as above (on the broker host, or anywhere the broker's config and the
   vault are reachable).
2. Copy the vault's contents: `python -m secret_broker.localstore import-bw
   --bw-config broker-config.json --store data/store.enc --key-file secrets/store_key`.
   `broker-config.json` is the broker's existing config with the `bw` backend block.
   It copies every login, secure note and SSH key in the broker's collection (and
   any item carrying `broker` metadata), with custom fields and the metadata parsed
   into a nested object, then reads each item back and compares before saying
   it succeeded. Use `--dry-run` first. It prints names and counts only.
3. Check: `list` shows the names you expect; `show NAME` shows metadata and field names.
4. Switch: stop the broker, replace the `backend` block with the `local` one, supply the
   key (file or environment variable) and start it. Check `asb status` (`backend` is
   `local` and `ok`) and `asb list` against the old catalog (the same names,
   `catalog.invalid` 0).
5. Keep the `bw` block, the vault and its API key around until you trust the new
   setup: rolling back is restoring the old `backend` block and restarting. New
   credentials added afterwards exist only in whichever backend was live.
   Rotation history (`previous_value`) is not copied.


## Upgrading

    cd /opt/stacks/asb
    docker compose pull broker && docker compose up -d --force-recreate broker

`docker compose` can report "Running" with a stale image, so check the new
behaviour afterwards: run `asb status` and compare `version` with the commit you
expect. To deploy and verify without a shell on the host, see [deploy.md](deploy.md).
Images are built by CI on every push to `main` as `ghcr.io/rgregg/agent-secret-broker:latest` and
`sha-<commit>`, and each release adds its version (`0.6.1` and `0.6`). Pin a version tag to choose when
you upgrade ([install.md](install.md#1-the-broker-server)).

## Backups and recovery

- The vault is the catalog, so backing up the vault backs up the credentials *and*
  their policies. With the local backend the store file is the catalog: back up
  `store.enc` (the `.bak` next to it is only the previous write) and keep the key
  and the recovery key somewhere else, because a backup without the key is useless
  and a backup next to the key is not encrypted in any useful sense.
- `data/audit.jsonl` is the audit trail: `python -m secret_broker.audit verify
  data/audit.jsonl` checks the hash chain. Keep a copy off the agent's host.
- `data/webpush.json` and `data/vapid.pem` are push subscriptions and the sending
  key. Losing them only means re-enabling push on each device.

## Moving from an older config file

Earlier versions listed secrets in a config file. Write their metadata onto the
vault items with `python -m secret_broker.import_catalog --config OLD.json
[--apply]` (dry run by default, with the broker stopped).
