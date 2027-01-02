# agent-secret-broker

Give a CLI agent (Claude Code, scripts, anything that shells out) access to
credentials **only after a human approves each use**, with a full audit trail.
Self-hosted, no MCP.

    agent                         broker                          you
      | asb http NAME ...           |                              |
      |---------------------------->|  push: "NAME, GET /x [LOW]"  |
      |                             |----------------------------->|
      |                             |      tap -> SSO login -> Approve
      |                             |<-----------------------------|
      |<-- response (secret masked) |                              |

The agent never holds the vault password or the approval channel. Approval
happens on a web page that only your authenticated SSO session can reach, from a
push notification or the dashboard.

![The approval page: a pending request with Approve, Deny and Always allow, and recent history](docs/img/requests.png)

- **The vault is the catalog.** Every login and secure note in the broker's
  Bitwarden/Vaultwarden collection is a credential, with safe defaults you can
  tune. No config file lists your secrets.
- **Pluggable storage, vault optional.** The broker talks to its store through a
  small, documented backend contract (Bitwarden/Vaultwarden, or a built-in
  AES-256-GCM encrypted file with an admin CLI and a one-time Bitwarden import),
  with a conformance test suite for writing your own:
  [docs/reference.md](docs/reference.md#backend-contract).
- **The agent never sees the value** in `http` mode: the broker makes the call and
  substitutes `{{VAR}}` placeholders itself.
- **Every machine gets its own credential.** `asb enroll` makes a per-client secret locally; you
  approve one card (matching a confirmation code), see, disable (reversible auto-deny) or revoke clients on the Clients tab, and
  every Always and timed approval you make is for that one client
  ([docs](docs/reference.md#clients-per-client-credentials-and-enrollment)).
- **The agent can ask for a credential without ever seeing it.** `asb request-credential` puts a card
  on the approval site; you type the secret there and the broker stores it. When a stored token
  stops working, `--replace` asks you for a new value the same way
  ([docs](docs/reference.md#credential-requests-the-agent-asks-the-human-supplies-the-value)).
- **Multi-step API flows stay in the safe mode.** `asb session open` asks you once for a time-boxed,
  host- and method-limited session (it cannot be extended); `asb http --session` then logs in, keeps the cookies and
  CSRF values inside the broker, and never shows them to the agent
  ([docs](docs/reference.md#http-sessions-multi-step-flows-with-one-approval)). For unattended jobs, an
  `http_session` rule opens a session with no tap, but only inside the hosts, methods and caps the rule names
  ([docs](docs/reference.md#auto-approving-sessions-http_session-and-ws_session)).
- **WebSocket services too.** `asb ws` has the broker hold a `ws://`/`wss://` connection and sign in itself (a
  per-credential handshake set by the operator), so the token never reaches the agent; one always-high approval,
  fixed deadline, frame and byte caps ([docs](docs/reference.md#websocket-sessions-the-broker-holds-the-connection)).
  A `ws_session` rule can approve a session for one server and path with capped time and frames.
- **Remote commands without handing over the key.** `asb exec` asks the broker to run one command or script over
  SSH; you see the exact command first and have 15 minutes to answer. On a busy server, **Allow for 30 min** (or
  Always) approves that machine's later commands there as that account up to the same risk rating, or everything
  with a second confirmation, with each one still audited with its full command
  ([docs](docs/reference.md#remote-commands-request-mode-exec)).
- **Approve from a Mac or a Linux desktop.** Optional approver apps sign in through your OpenID Connect provider,
  show pending requests and post banners with Approve and Deny: a menu bar app (macOS 14+) and a GNOME tray app
  (Ubuntu 24.04+, updated through apt) ([docs](docs/reference.md#approver-app-api-approver_api)).
  Do not run agents on a computer where you approve.
- **Every use is approved or explicitly allow-listed**, rated by a risk model, and
  written to a hash-chained audit log.

## Quick start

1. **Run the broker**: on any machine with Docker, the [quick start](docs/quickstart.md) is one compose file and
   two commands (encrypted local store, HTTPS and sign-in included). With Bitwarden or Vaultwarden and your own
   SSO proxy: [docs/setup.md](docs/setup.md).
2. **Install the CLI** on the agent's machine and enroll it with the broker:
   [docs/install.md](docs/install.md) (Homebrew or the release archive; also the optional root helper and the macOS
   and Linux approver apps).
3. **Tell the agent about it**: `asb agent-setup` writes a short, marked block into the
   instruction files of Claude Code, Codex and Copilot
   ([docs/cli.md](docs/cli.md#teaching-an-agent-to-use-it)). The CLI documents itself: `asb guide`.

Then:

    asb which api.example.com
    asb http example GET https://api.example.com/v1/things \
        -H 'Authorization: Bearer {{EXAMPLE_TOKEN}}'
    # you are notified and approve; the response comes back

When the broker expects a newer `asb` than the one on a machine, `asb` says so on stderr (at most once a day)
and points at the [release page](https://github.com/rgregg/agent-secret-broker/releases/latest); `asb version`
shows where you stand. The agent is told to ask you first and never to update on its own.

## The web app

`https://<your approval site>/` has these tabs: **Requests** (what is waiting, and
recent history), **Policies** (only policies that cover several credentials, each with Revoke),
**Credentials** (open a credential to edit its hosts, TLS pin and approval mode and its values on **Settings**, and on **Policies** its standing approvals, auto-approve rules, risk guidance and SSH host policy and rules, without opening the vault), and
**Settings** (browser and push notifications, and **YOLO mode**). It follows your system light or
dark setting and works on small screens.

**YOLO mode** (Settings, after a red confirmation) approves almost every request without asking for up to 8
hours, whatever its risk: a red banner counts down on every page, it ends by itself, on a restart or when you turn
it off (also from the Approver apps), sessions it opened end with it, and every request is still rated and audited,
tagged `yolo`. Turning it on also approves the requests already waiting, by the same rules. Credential writes (`asb store`, `--store-as`), credential requests, proposals and plans still ask.
Agents can't turn it on or tell that it is on. See [YOLO mode](docs/reference.md#yolo-mode-approve-everything-for-a-while).

## Documentation

| | |
|---|---|
| [docs/install.md](docs/install.md) | What each release file is and how to install it: broker image, `asb`, the root helper, the macOS app |
| [docs/quickstart.md](docs/quickstart.md) | Run your own broker in a few minutes: one compose file, HTTPS, backups and upgrades |
| [docs/setup.md](docs/setup.md) | Install and configure the broker, step by step (vault, SSO proxy) |
| [docs/deploy.md](docs/deploy.md) | Deploy through Komodo's API and verify with `asb status`, no host shell needed |
| [docs/cli.md](docs/cli.md) | Install `asb`, use it, and set up agents; exit codes; troubleshooting |
| [docs/guidance.md](docs/guidance.md) | Per-credential risk guidance: how it works and starter texts for common services |
| [docs/rehearsal.md](docs/rehearsal.md) | `tools/rehearse_local_backend.py`: an end-to-end rehearsal of the encrypted local backend (real broker, real CLI, Docker) before you rely on it |
| [docs/proposals/task-plans.md](docs/proposals/task-plans.md) | Plan mode: one approval for an unattended job's exact calls, with an absolute deadline (`asb plan`) |
| [docs/reference.md](docs/reference.md) | How it works: catalog format, policy and risk, notifications, storing credentials, audit, threat model |

## Threat model, in one paragraph

This protects against an agent (or a prompt injection steering it) using
credentials without you noticing. It does **not** protect against an agent that
already holds other credentials to your SSO provider, vault, notification service
or the broker's host: those bypass the gate, so move them behind the broker or
remove them. Details in [docs/reference.md](docs/reference.md#threat-model-honestly).

## Development

    pip install -r requirements.txt
    python3 tests/run_tests.py            # parallel (a few minutes on a laptop); CI runs it as 4 shards
    python3 -m unittest discover -s tests # the same tests, one process

Tests never sleep for a timeout: time-bounded behavior (request ttls, idle locks, expiry) is driven with
fake clocks or by expiring the request directly (`tests/_fast.py`).
See `AGENTS.md` ("Writing tests") before adding tests: it covers how to avoid tests that cannot fail.

The broker is Python 3.12; runtime dependency: `pywebpush` (pinned in `requirements.txt`). The CLI is Rust
(`crates/asb-cli`); the suite runs it as a subprocess, so it needs a Rust toolchain (`tests/asb_cli.py` builds it
with cargo, or set `ASB_CLI` to a built binary).

## License

MIT
