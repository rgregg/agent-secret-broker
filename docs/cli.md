# The `asb` command line and agents

`asb` is a single binary (Rust; Linux and macOS). An agent (or you) runs it to find a credential and use it;
each use waits for your approval.

The old Python client (`client/asb`) was removed in January 2027; if a machine still runs it, install the release
binary in its place (see [Install](#install)). Its `client.json` works unchanged.

## Install

On each machine where an agent runs, install `asb` from the release (Homebrew, or the archive for your platform,
checked against its `.sha256`) and enroll the machine. [install.md](install.md#2-asb-the-command-line-every-agent-machine)
has the exact commands. In short:

    brew install rgregg/tap/asb                                  # or the release archive, see install.md
    asb enroll --name build-box --url https://asb-api.example.com
    asb list           # names, placeholder variables and hosts; no approval needed

`--url` is the broker's client API (port 8800 behind TLS). `asb enroll` gives the machine its own key, after
you approve it on the approval page (see [Several machines and several users](#several-machines-and-several-users)).
Instead of `client.json` you can set `SECRET_BROKER_URL` and `SECRET_BROKER_KEY` (an enrolled client's key) in the
environment.

## Everyday use

    asb which api.example.com             # which credential covers this host?
    asb list [--json]                     # everything available
    asb status [--json]                   # broker version, uptime, catalog health (no approval)
    asb version                           # this asb's version, the one the broker expects, how to update

    asb audit [--request ID] [--event E[,E]] [--secret NAME] [--since 15m] [--tail] [--json]
    asb audit verify                      # is the audit log's hash chain intact?

    asb http NAME METHOD URL [-H 'K: V']... [-d BODY | -d @file | -d @-]
        e.g.  asb http grafana GET https://grafana.example.com/api/health \
                  -H 'Authorization: Bearer {{GRAFANA_TOKEN}}'
    asb http NAME METHOD URL ... -o FILE  # stream a large or binary body to FILE (-o - for stdout)

    asb NAME[,NAME] -- command args...    # run a command with the value in its environment
    asb sudo -- command args...           # run a command as root through the root helper (you approve it)
    asb exec NAME HOST [--user U] [--port P] [--timeout S] -- command args...   # the broker runs it on HOST over SSH
    asb exec NAME HOST --script FILE [--interpreter sh|bash]                    # or a script, sent on stdin

    printf '%s' "$VALUE" | asb store NAME --hosts a.example.com   # add a credential
    printf 'A=...\nB=...\n' | asb store NAME --hosts a.example.com --keys   # one credential, variables A and B
    printf '%s' "$VALUE" | asb update NAME                        # rotate one (needs approval)
    asb update NAME --add-host H[,H] --remove-host H[,H]          # change its allowed hosts (a human always decides)
    asb update NAME --pin-from HOST[:PORT][,HOST]                 # asb 1.4+: re-pin a renewed TLS certificate (a human always decides)
    asb update NAME --tls-fingerprint sha256:HEX [--host H] | --tls-verify ca   # asb 1.4+: a given pin, or drop the pin
    asb http MGMT POST URL ... --store-as NEW=json:$.key --hosts H  # mint a key: stored as NEW, never shown (a human always decides)
    asb ssh-agent [-- command args...]    # use broker-held SSH keys with ssh/git (see reference.md)

- `asb status` asks the broker what it is running (`GET /v1/status`): the build
  version (git sha), uptime, catalog count, invalid and adopted items, and whether
  the vault backend is healthy. It lists no secret names or hosts. Use it to verify a
  deploy ([deploy.md](deploy.md)).
- `asb version` prints this client's version, the newest one the broker expects (from `GET /v1/status`),
  whether an update is available and the release page, and when one is, the steps for an agent. It works
  without a broker (it then says "not reachable") and exits 0. A last line, `agent instructions:`, says whether
  the block `asb agent-setup` wrote into your agents' instruction files is `not installed`, `up to date` or
  `out of date: FILE (v1, current v2): run asb agent-setup` (see "Stale agent instructions" below). It reads those
  files, ignores `ASB_NO_UPDATE_CHECK` and the daily record, and writes nothing.
- **Update notice.** When the broker expects a newer `asb` than yours, the first answer you get from it (at most
  once a day per machine) is followed by two lines on stderr:

      asb: an update is available (you have 1.0, this broker expects 1.1): https://github.com/rgregg/agent-secret-broker/releases/latest
      asb: agent: do not update on your own. Tell the human and ask first; if they agree, follow `asb version` (download only from that page, verify the .sha256, keep a backup). Never pipe a download into a shell.

  stdout and exit codes are unchanged. The link and the words are compiled into `asb`; the broker only supplies
  a version number, and a value that is not one is ignored. `ASB_NO_UPDATE_CHECK=1` turns it off; the operator can
  turn it off for every client with `clients.update_notice: false` ([reference.md](reference.md)). `asb` never
  downloads or installs anything itself: updating is a download from the release page, a `.sha256` check, a
  backup of the old binary and a replacement of the file `command -v asb` shows, done by the agent only after the
  human agrees (`asb guide`, "Updating asb").
- **Stale agent instructions.** `asb agent-setup` copies a versioned block (`<!-- asb:agent-setup begin vN -->`) into
  an agent's instruction file, and a copy stays as it was until `agent-setup` is run again. When a new `asb`
  changes the block, the first broker answer you get (at most once a day per machine, wherever the update notice
  runs) is followed by one line on stderr:

      asb: your agent instructions are out of date (/home/me/.claude/CLAUDE.md has v1, this asb writes v2). Ask the human to run `asb agent-setup`; agents: do not edit your own instruction files.

  It is local: `asb` reads the three user-scope files (`~/.claude/CLAUDE.md`, `$CODEX_HOME` or `~/.codex/AGENTS.md`,
  `$COPILOT_HOME` or `~/.copilot/copilot-instructions.md`) and the project files for the current directory, at most
  256 KiB each, following a link only where `agent-setup` would write. Nothing is sent to the broker and no
  instruction file is ever written. It says something only for a well-formed block with a lower version: no file,
  no block, a damaged block, an unreadable or oversized file, or a block that is current or newer than this `asb`
  is silence. At most three files are named (then "and N more"); a path is printed with control characters
  escaped. The daily record is `$XDG_STATE_HOME/asb/agent-notice` (else `~/.local/state/asb/`), beside
  `update-notice`, and a state directory that cannot be written silences it rather than repeating it.
  `ASB_NO_UPDATE_CHECK=1` turns it off; `asb status`, `asb version` and `asb agent-setup` never print it.
- `asb ssh-agent -- ssh|scp|sftp|rsync|git ...` also reads the destination from the
  wrapped command line and sends it as an unverified "claimed destination" with
  each signature request (nothing is sent if it cannot be told; `eval "$(asb
  ssh-agent)"` has no command, so no claim). The agent also accepts OpenSSH's
  `session-bind@openssh.com` so the broker can verify the server's host key
  (OpenSSH 8.9+). A long-lived agent learns the server's name from
  `asb ssh-agent hint %H %p %f`, run by ssh as its `KnownHostsCommand` (OpenSSH 8.5+;
  `asb ssh-agent --install-config` adds it to `~/.ssh/config`), and sends it only
  with the login whose verified host key matches. See [reference.md](reference.md#ssh-keys-the-broker-signs-the-key-never-leaves).
- `asb audit` is for debugging: what happened to my request? It reads a
  **redacted** view of the broker's audit log (`GET /v1/audit`, see
  [reference.md](reference.md#audit-api-for-the-agent)) with the agent's own client key and
  needs no approval. `asb audit --request ID` (the id is in the broker's reply) prints that
  request's timeline; `--since 15m`, `--event failed`, `--secret NAME` and `--source S`
  filter; `--limit N` (default 100, max 500) with `--before SEQ` / `--after SEQ` pages;
  `--tail` follows new events every 2 seconds until Ctrl-C; `--json` prints the broker's
  response. It never shows risk verdicts, approval policy or values; full detail stays in
  the approval site's History page. `asb audit verify` checks the log's hash chain.
- `{{VAR}}` placeholders (the names `which` and `list` show) are replaced
  **inside the broker** in the URL, headers and body, so the agent never sees the
  value. This is `http` mode and it is the one to prefer.
  * The URL and header names/templates must be plain ASCII with no spaces or control
    characters (percent-encode: `?q=caf%C3%A9`; an internationalised host must be written as
    punycode). A `{{VAR}}` may not appear in the scheme, host or port. A trailing newline in
    a stored value is dropped when it is placed in a URL or header.
  * You may not set `Host` (unless it equals the URL's host), `Content-Length`,
    `Transfer-Encoding`, `Connection`, `Cookie`, `Upgrade`, `TE`, `Proxy-*` or
    `X-Secret-Broker-*`, nor the same header twice with different spelling.
  * Unless you send your own `User-Agent`, the broker identifies itself as
    `agent-secret-broker/<build> (+https://github.com/rgregg/agent-secret-broker)` instead of urllib's default,
    which Cloudflare and similar services block. The same default is used for its WebSocket handshakes and
    its own notification and model calls; the `asb` clients send `asb/1 (+...)` and `asb-client/<version> (+...)`,
    and the sudo helper sends `asb-root-exec/<version> (+...)`.
    To allow-list it, match on the `agent-secret-broker/` prefix.
  * `Set-Cookie` is removed from the response in plain `http` mode. Cookie flows need an HTTP
    session (below).
  * A failed call says only `release failed: <timeout|tls|dns|connection|invalid request|vault|other>`.
    `invalid request` means that a value filled into the request could not be sent as written; it
    reveals nothing else. A destination the broker refuses reads as `connection`.
- `NAME -- command` (env mode) hands the value to a command on the agent's host.
  The broker cannot check what the command does with it. If the credential is
  `approval: allow` (and not limited to `auto_modes: ["http"]`) and the request
  rates within `risk.auto_approve_max`, it runs without a prompt, and the
  plaintext value is released to this machine; a script that cannot be read or
  comes from stdin always asks. A standing approval (Always or timed) can cover it too.
- `asb sudo -- command` runs the command as root through the compiled helper `asb-root-exec`, which asks the
  broker itself. You approve the exact command, the helper runs only programs its admin put on its
  allow-list, and no password exists anywhere. Install, the allow-list and what it refuses:
  [root-exec.md](root-exec.md).
- `asb exec NAME HOST -- command args...` is for any command you would otherwise `ssh` for. NAME is an SSH key
  credential, HOST a name (a host or port the key does not pin yet, or whose SSH key changed, asks the human, who sees the
  server's key fingerprint and can approve once or remember it); the broker (not your machine) connects, runs exactly that text and
  returns the output, so a person, the risk check and an auto-approve rule see the command before it runs. stdout and
  stderr go to the same streams and the exit code is the remote command's. If the broker could not run it, `asb`
  prints `asb: exec failed: LABEL` (`timeout`, `output_cap` or `internal`, and from an older broker
  `host_key_mismatch`, `host_not_pinned`, `connect_failed`, `auth_failed` or `ssh_unavailable`) and exits 3; denial
  is 4 and expiry 5, as everywhere. If the broker cannot reach the server (it does not answer, the broker may not
  connect there, or the account does not accept the key), nobody is asked: `asb` prints
  `asb: exec: cannot reach ryan@nas.lan:22 (no answer). Nothing ran and nobody was asked.` and a hint line
  (usually `asb ssh-agent -- ssh ryan@nas.lan`, if your machine can reach it), and exits **10**. The same failure
  found only after approval says `after approval (REASON). Nothing ran.` and also exits 10.
  Options: `--user` (default: your local `$USER`; with no usable `$USER` it is required), `--port` (default 22),
  `--timeout` (seconds, 1 to 600). Each word after `--` is one argument, joined with
  shell quoting (`-- echo 'a b'` passes one argument): a pipe, redirect or variable needs `-- sh -c '...'` or
  `--script FILE` (at most 32 KiB of text, sent byte for byte to `sh -s` or `bash -s`). A command is at most 4096
  characters; control characters other than tab and newline, and hidden characters, are refused before anything is
  sent. Output arrives when the command ends. The broker side (enabling it, host pinning, rules) is in
  [reference.md](reference.md). Added in `asb` 1.2.
- **Scripts are shown to you.** For `NAME -- command`, `asb` looks for the script
  file the command runs and sends its text with the request, so the approval card
  and the risk check see what the script does, not just `bash deploy.sh`. It skips
  leading wrappers (`env VAR=..`, `sudo`, `doas`, `nohup`, `time`, `timeout N`,
  `nice`, `stdbuf`, `exec`, `command`; the broker understands only this short list,
  anything launched through xargs, parallel, watch, su, flock, setsid, strace and the
  like prompts), then takes either an interpreter's script file
  (`bash`, `sh`, `zsh`, `python3`, `node`, `deno`, `bun`, `ruby`, `perl`, `php`,
  `pwsh`, `awk -f`, `sed -f`: the first operand that is a file) or the command
  itself when it is an executable text script (a bare name must be found on PATH and
  start with `#!`). The broker applies the same rules to the argv it receives and
  **auto-approves only commands it positively understands**: a script file with a
  matching entry, a restricted `sh -c` string, a known wrapper around those, or a
  short list of programs that cannot run other commands (cat, ls, grep, curl as a
  plain fetch with a fixed set of flags, ...). Anything else, including git,
  docker, make, npm, find, wget, openssl, `python -c` and a command with an
  unlisted option, always prompts and is not covered by a time-boxed grant either (see
  docs/reference.md for the full rules and the cost). `asb` sends its working
  directory as `cwd` and each entry's `path` is absolute (symlinks resolved, with
  `given` holding the path as named when it differs); the broker matches the
  operand to an entry by full normalised path, never by file name alone. Inline code (`-c`, `-e`, `-m`) is already in the command and
  reads no file. Limits: at most 3 files, 32 KB of text each (larger files send only
  the head and say so; the hash is of the whole file), text only (a binary, missing,
  unreadable, oversized or protected file is reported as such, never read), one
  `realpath` per file and never `~/tokens`, `~/.ssh`, `~/.config/secret-broker`,
  `/proc`, `/sys` or `/dev`. A script on standard input (`bash -s`, `python -`)
  cannot be seen and is reported as such, which makes the request look more
  opaque. Nothing is executed to find a script, and files the script itself
  includes or downloads are not followed.
  Just before running, `asb` re-hashes each script it sent; if one differs it does
  not run the command, prints `asb: script PATH changed after it was reviewed` and
  exits 6. **This is advisory and best effort**: the client is the agent, so it
  cannot prove what finally runs (a script can call others, and the agent could run
  something else). It catches an edit between the request and the run, nothing more.
  Obvious secrets in the text (`token=...`, `Bearer ...`, `password=...`, AWS and
  GitHub key patterns, private key blocks) are replaced by `[redacted]` by the
  broker before the text is stored, shown or sent to a model.
- Every use asks you to approve, in the browser or from the push notification. The
  command waits, up to about 5 minutes. **A denial or timeout is final**: the
  agent should stop and tell you what it needed rather than retry or look for
  another way.
- Values are only ever read from stdin (or a hidden prompt), never from an
  argument, so they stay out of shell history and `ps`.
- `asb help COMMAND` gives usage and an example for one command, and `asb guide`
  prints the manual written for agents.

### Large and binary responses: `asb http ... -o FILE`

Without `-o` the broker returns at most 1,000,000 bytes. A body that is not text arrives exactly (`asb` writes the
bytes), unless it contains the credential, in which case the call fails with `credential_in_response`. If the upstream sent
more than the cap, `asb` prints `asb: response truncated at the broker's 1000000-byte cap; use -o FILE for the whole body` on
stderr (the exit code is still decided by the status).

    asb http photos GET https://photos.example.com/api/assets/ID/original \
        -H 'Authorization: Bearer {{PHOTOS_TOKEN}}' -o photo.jpg
    asb http backups GET https://backup.example.com/dump.sql.gz -H 'X-Token: {{T}}' -o - | gunzip | head

`-o FILE` asks for the same approval as any call, then streams the body from the broker to FILE, byte for byte, up to the broker's
`downloads.max_bytes` (256 MB by default), with no partial file ever at FILE:

- The body goes to a temporary file in FILE's directory (`.FILE.asb-XXXXXX`, mode 0600, created once the call is
  approved; the directory is checked before the request, so an unwritable one fails before you are asked). It is renamed over FILE only when the broker records the transfer as
  `complete` with exactly the byte count `asb` received (never on the connection ending alone). Any other end deletes
  the temporary file and leaves FILE as it was (absent, or the old file untouched).
- If FILE is a symlink, the symlink is replaced by the new file, not written through. The result has mode 0600, whatever
  FILE had before.
- `HTTP <status>` goes to stderr when the response starts, then `asb: wrote N bytes to FILE`. A 4xx or 5xx body is still
  written (it is what the server said) and the exit code is 22.
- `-o -` writes to stdout. The bytes are the same, but an abort can leave partial output already on stdout; `asb` says how
  many bytes (`N bytes already on stdout are incomplete`) and exits 3.
- `-o` works with `--session` (it costs one call; header and cookie captures work, `json:` captures do not) and `--plan`
  (the frozen request, under the plan's rule). With a session, `asb` prints the same `asb: session: N calls left, Ss left;
  captured ...` note as the in-memory path.

A download is never masked: the first credential spelling aborts it. Refused up front with exit 2 and no request: a `json:`
capture together with `-o`, and a FILE that is an existing directory. Exit codes: 0 done (status below 400), 22 done with a
status of 400 or more, 2 usage, 7 or 8 a session or plan ended or refused (as for any call), 4 and 5 as for any call, and 3
for an aborted download, with a fixed message and nothing written:

| `asb: download aborted: ...` | cause |
|---|---|
| `the response contained the credential` | the scanner found it |
| `the response is larger than the broker's download limit` | `downloads.max_bytes` |
| `the server's connection failed` / `the server stopped sending` | upstream error / 30 s without a byte |
| `access was revoked while it ran` | the plan, session or client was revoked or closed |
| `the broker refused the download (access ended or the request no longer matches)` | refused before any body byte in a way no other exit code covers (for example, this client was disabled); an ended plan or session exits 7 and a plan request that no longer matches exits 8 instead |
| `the server sent a compressed or encoded response the broker cannot check` | `Content-Encoding` other than identity |
| `the transfer was interrupted` | anything else, including a missing or inconsistent record from the broker |

An `asb` killed during the transfer (Ctrl-C) can leave a `.FILE.asb-*` file behind (nothing is on disk while it waits
for approval); FILE itself is never touched. How it works, the wire format and the
masking rule: [reference.md](reference.md#responses-one-masking-rule-binary-bodies-and-downloads).

### Proposing auto-approve rules

    asb rules propose --file FILE|-        JSON: {"rules": [...], "exec_readonly": [...], "guidance": [...], "note": "..."}
    asb rules status ID                    outcome of a proposal (no approval)

An agent cannot add auto-approve rules, `exec.readonly` entries or guidance; it can **propose** a batch. Each rule is
the configuration's `auto_approve` shape with one `secret`; each entry may carry a `note` and an `expiry` (`never`,
`30` or `90` days). The broker checks everything first (a bad entry refuses the whole proposal, exit 3, naming the
field). The human sees every entry's full scope and risk notes, ticks entries or all of them, and may shorten the
expiry. `propose` waits and prints one line per entry:

    applied: rule ha: ha states
    applied: exec.readonly: qm list
    denied: guidance ha
    failed: rule sonarr: sonarr queue (rate limited)

A failed entry ends with why, in a few fixed words: `rate limited`, `backend unavailable` or `conflict` (the vault
was busy: the broker already retried, so propose those entries again later), `a rule with that name exists`,
`limit reached`, `invalid` (the credential, its hosts or a client changed), `the vault cannot store rules` or
`other error`. The vault's own error text is never shown.

Exit codes as for guidance: 0 if at least one entry was applied, 4 denied, 5 expired, 3 broker problem or nothing
applied, 2 usage. Details: [reference.md](reference.md#policy-proposals-rules-read-only-commands-and-guidance).

### Machine names

    asb hosts list [--json]                          the human's names: NAME <tab> ADDRESSES <tab> NOTE
    asb hosts import FILE|- [--label TEXT]           propose a JSON list: [{"name","addresses","fingerprints","note"}]
    asb hosts set NAME ADDR [ADDR...] [--note TEXT]  propose one machine (an ADDR starting SHA256: is a host key)

The machine list lets an approval say "frigate-server-v2 (10.0.1.175)" instead of a bare address. Reading it needs no
approval. An agent cannot name a machine itself, because a name shown next to an approval must be the human's:
`import` and `set` stage a proposal that waits on the Policies page until the human applies or discards it (exit 0
once staged; invalid entries are skipped and listed on stderr; exit 3 when nothing was valid or 5 proposals are
already waiting). Details: [reference.md](reference.md#machine-names-the-machine-list).

### Admin read

    asb admin [--json]                               is Admin read on for this client? (works without it)
    asb admin clients [--outdated] [--json]          every client: name, state, version (a sudo helper's labelled), last seen, address, claim
    asb admin broker [--json]                        build, uptime, backend type, notifiers, configured features
    asb admin credentials [NAME] [--json]            kind, variable names, allowed hosts, TLS pins, SSH fingerprint
    asb admin failures [--days N] [--json]           daily counts of requests rejected by validation (1-30 days)

Read-only facts for an agent that maintains the broker, available while the human has turned on
**Admin read** for this client (Clients tab, the client's Details dialog, 8 hours or 7 days). There is no approval
prompt and nothing can change: the views hold no secret value and nothing about approvals, policy, rules, grants,
risk or notifications. Each read is audited and listed for the human. 30 calls per 10 minutes. Exit 0 ok, 1 nothing
to show (an empty list, `--outdated` with none, or no such credential), 2 usage, 3 Admin read is off, rate limited or refused.
Details: [reference.md](reference.md#admin-read-read-only-admin-views-for-an-agent).

### Proposing risk guidance

    asb guidance propose FILE|-            JSON: a list of {"name","text"} or {"entries": [...]}
    asb guidance propose --from-dir DIR    DIR/NAME.txt, one file per credential
    asb guidance status ID                 outcome of a proposal (no approval)

Risk guidance tells the classifier how to rate a credential's requests and can lower ratings,
so an agent cannot set it; it can only **propose** it. `propose` sends 1 to 25 entries (text up
to 2000 characters, empty text proposes removing the guidance; the whole request is limited to
100 KB), prints `asb: proposal ID sent`, waits ("waiting for approval... review
each entry on the approval page") and then prints the outcome, names only, with the reason after a
failed name:

    applied: komodo
    denied: grafana
    failed: ha (rate limited)

Exit codes: 0 if at least one entry was applied, 4 if you denied it, 5 if it expired (about an
hour), 3 if the broker is unreachable, refused it (unknown name, proposals disabled) or applied
nothing, 2 for usage errors. `asb guidance status ID` prints the same for a proposal already
sent, with the same exit codes. It prints `pending` (exit 0) until the human has decided and
every ticked entry has been applied (a large proposal can take a minute or more while the broker
spaces and retries vault writes); after a Retry of failed entries it prints the updated lists. There is deliberately no command
to read current guidance: the client never sees it. The review flow and its safeguards are in
[reference.md](reference.md#guidance-proposals-agent-written-human-approved) and
[guidance.md](guidance.md#letting-an-agent-propose-guidance).

### Asking the human for a credential

    asb request-credential NAME --kind token|login --for "purpose" [--host H[,H]]... [--var VAR] [--mode http|env]
    asb request-credential NAME --replace --for "purpose" [--var VAR]
    asb request-credential NAME --ws home-assistant|FILE|off --for "purpose"
    asb request-credential NAME --kind oauth2 --for "purpose" (--auth-url URL --token-url URL | --issuer URL)
        [--scope "a b"] [--resource URI]... [--audience A] [--client-id ID] [--client-auth basic|body] [--host H]...

When the agent needs a service the broker does not know, it runs this instead of asking in chat or
reading a secret itself. A card appears on the approval site (and a notification that names only the
credential); you open it, type the token (or username and password) into the form there, can edit the
name, hosts, mode and variable, and press Store. `asb` prints `stored: NAME` and nothing secret: it never
sees the value and never reads stdin. `--for` (one line, up to 300 characters) is shown to you as the agent's
unverified claim. `--host` may repeat or be comma separated; `--mode http` (default) needs at least one,
`--mode env` may have none. `--var` suggests the placeholder (for a login, the prefix of `NAME_USERNAME` and
`NAME_PASSWORD`). The request waits about 15 minutes (`credential_requests.ttl_s`).

**`--kind oauth2` asks you to sign in at an OAuth 2.0 / OpenID Connect provider** (X, Google, Authentik, ...).
The agent sends only the endpoints (or `--issuer`, read from its discovery document), scopes and hosts. On the
card you enter the client ID and secret, press Continue to sign-in, sign in at the provider, and the broker's own
callback (`APPROVE_BASE_URL/oauth2/callback`: register it with the provider) exchanges the code (PKCE S256, state
checked) and stores the tokens; it keeps the access token fresh from then on. Signing in again is the **Sign in
again** button on the credential's page. Details and worked examples:
[reference.md](reference.md#signing-in-with-oauth-the-human-signs-in-on-the-approval-page). Added in `asb` 1.3.

**`--replace` asks for a new value of a credential that already exists**: a token that expired or was
rotated, which the agent cannot supply itself (`asb update` needs the value on stdin, and the agent does not
have it). The card says it is a replacement and the form has one secret field and nothing else: the
credential keeps its hosts, variables and approval policy, the old value is kept as `previous_value`, and
nothing can change where the value goes. `--var` picks the variable when the credential has several (a
login's password, say; the value goes to that one only). It takes no `--kind`, `--host` or `--mode`, and
`asb` prints `replaced: NAME`. An SSH key cannot be replaced this way.

**`--ws` proposes a WebSocket setup** so `asb ws` can open sessions with the credential: `home-assistant` (the
preset) or a file holding the `ws` JSON object. With `--kind` (a new credential) the entry page shows it with an
"Also allow WebSocket sessions" box that starts unticked. Without `--kind` it asks to change an existing
credential's setup (`off` removes it): you see the setup now and proposed and press Apply or Deny, and `asb`
prints `ws updated: NAME`. The broker checks the setup before you are asked. See
[reference.md](reference.md#proposing-a-websocket-setup).

Exit codes: 0 stored, 4 denied, 5 expired, 3 the broker refused it (the name exists: use `--replace`, or
`asb update` if you hold the value; invalid name; too many pending; disabled; with `--replace`, no such
credential or an SSH key) or the vault write failed, 2 usage errors. After it succeeds the agent uses the
credential through the normal flow, which still asks you on every use. Details, the safeguards and the
prompt-injection stance are in
[reference.md](reference.md#credential-requests-the-agent-asks-the-human-supplies-the-value).

### Plans for unattended jobs

A plan approves an exact list of calls for an unattended job; a session (below) approves hosts and methods for a login-style flow. Use one or the other for a call (`--plan` or `--session`, never both); both are refused, never prompted, outside what you approved, and neither follows redirects.

    asb plan submit FILE|- [--no-wait]      the manifest; waits for you (about 15 minutes), prints the plan id
    asb http NAME METHOD URL ... --plan ID  (or ASB_PLAN=ID) one call under the plan
    asb plan status ID [--json]             state, rules, uses used/max, time left (your own plans)
    asb plan list [--json]                  this client's plans
    asb plan close ID                       abandon your own plan early

For a job that runs with nobody there to approve: the agent writes a manifest of the calls it will make, you
read a rendering of every rule once and approve the whole plan (for a duration you may shorten), and calls
that match a rule then run with no prompt until the deadline. A call that does not match is **refused**
(exit 8, with a reason class such as `no_rule` and `why: path`), never turned into a prompt; making it
without `--plan` asks as usual. Do not submit a plan for one call. Plans need this machine's own credential
(`asb enroll`), end at their absolute deadline, cannot be renewed and are lost
when the broker restarts (exit 7, `kind: unknown`: submit again). `asb help plan` has the manifest format and
the matching rules (exact host, segment-aligned path, no query string on a write unless its keys are listed,
ASCII paths with only `%20` percent-encoded, a fixed header allowlist, exact GraphQL documents, no redirects); the
full description is in [reference.md](reference.md#plans-task-scoped-grants-for-unattended-jobs).

Plan exit codes: 7 the plan has ended or is not usable (`kind` is `ended`, `exhausted`, `closed`, `revoked` or
`unknown`): stop and submit a new plan; 8 the call is outside the approved plan (`no_rule`, `uses_exhausted`,
`wrong_policy`): do not retry it; 9 slow down (`rate_limited` or `inflight_limit`), retry after the printed
seconds. These match the http-sessions exit codes.

### HTTP sessions: login and cookie flows without a script

    asb session open NAME --for "purpose" --host H [--host H2]... [--methods GET,HEAD,POST] [--ttl 15m] [--max-calls N]
    asb http NAME METHOD URL ... [--session ID] [--capture NAME=header:X|cookie:NAME|json:$.a.b]...
    asb session status ID
    asb session close ID

Use plain `asb http` for one call or a few independent ones, **`--session` for a multi-step HTTP flow** (log in, reuse the
cookie, carry a CSRF token, log out), and env mode only when a program needs the secret itself (an official CLI, a
library). Do not write a script around `curl` or `requests` to do an HTTP flow.

`open` shows you a card (credential, hosts, methods, time limit, call cap, client) and prints a session id when you
approve. Hosts are required (`HOST` for ports 80 and 443, or `HOST:PORT` for exactly that port) and the host must be inside the credential's `allowed_hosts`; methods default to GET and HEAD
(declare POST, PUT, PATCH, DELETE or OPTIONS); the default is 15 minutes and 200 calls, and the broker has a
maximum. The deadline is absolute: it is never extended or renewed, however much the session is used. Then every call
is made with `--session ID` (preferred: `export ASB_SESSION=ID`, which keeps the id out of the process list; the flag wins over it; unset it when the flow is over) and needs no further approval: the broker keeps the cookies (and removes `Set-Cookie` from what
the agent sees) and `--capture` stores a response value for later `{{session.NAME}}` use in the URL, headers and body. A
UniFi-style flow:

    SID=$(asb session open unifi --for "list clients and rename one" --host unifi.local:443 --methods GET,HEAD,POST,PUT)
    asb http unifi POST https://unifi.local/api/auth/login --session $SID -H 'Content-Type: application/json' \
        -d '{"username":"{{UNIFI_USERNAME}}","password":"{{UNIFI_PASSWORD}}"}' --capture CSRF=header:X-CSRF-Token
    asb http unifi GET  https://unifi.local/proxy/network/api/s/default/stat/sta --session $SID
    asb http unifi PUT  https://unifi.local/proxy/network/api/s/default/rest/user/ID --session $SID \
        -H 'X-CSRF-Token: {{session.CSRF}}' -d '{"name":"x"}'
    asb session close $SID

Redirects are never followed (you get the 3xx and its `Location` and make a new call). A call outside the session's hosts, ports or methods, or past its cap, is refused (exit 8), not prompted: open a new session. When the
session has expired, been closed or revoked, or was never yours, the call exits 7. Only the client that opened a session can use
it. Details, limits, the threat model and the audit events are in
[reference.md](reference.md#http-sessions-multi-step-flows-with-one-approval).

### WebSocket sessions: a connection the broker holds

    asb ws NAME URL [--ttl 15m|900] [--max-frames N]      # open; a human approves one card; prints the id
    asb ws send [ID] TEXT|-       asb ws recv [ID] [--wait S] [--max N] [--json]       asb ws close [ID]
    asb ws [ID] [--linger S] [--close]                    # line relay: stdin lines out, frames in on stdout

For services that speak WebSocket (Home Assistant's `/api/websocket`). The broker connects, signs in with the credential's
operator-configured handshake and relays **text** frames; the token never reaches you. The card is always high risk and is
never auto-approved. Once approved, **what you send is not filtered**, so send only what the task needs. `export
ASB_WS_SESSION=ID` lets the later commands omit the id. Received frames have the credential masked. A binary frame arrives with
`recv --json` (base64 in `b64`, inside the one JSON object `recv --json` prints, whose `frames` array holds text and binary
frames), or as `withheld: "credential"` when it carried the credential or part of it (the broker audits `ws_frame_withheld`);
without `--json` a note with its length goes to stderr. `recv` says when the broker paused reading because the buffer was full
(nothing is dropped). In the line relay, newlines inside a received frame print as spaces.

    ID=$(asb ws ha wss://ha.example.com:8123/api/websocket --ttl 10m)
    asb ws send $ID '{"id":1,"type":"config/area_registry/list"}'
    asb ws recv $ID --wait 5
    printf '%s\n' '{"id":2,"type":"get_config"}' | asb ws $ID --linger 2
    asb ws close $ID

Exit codes: 0 ok, 2 usage, 3 refused (credential not set up for WebSocket, host not allowed, too many sessions, connect or sign-in
failed), 4 denied, 5 unanswered, 7 ended (expired, closed, revoked, idle, the server closed the connection, unknown), 8
refused (frame or byte cap, oversize frame, rate limit). Details, the operator `ws` setting (handshake steps, query and
header sign-in), limits and the threat model: [reference.md](reference.md#websocket-sessions-the-broker-holds-the-connection).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Nothing found (`which`, `list`, `audit`); `audit verify`: the chain is broken |
| 2 | Usage or configuration error |
| 3 | Broker unreachable, or it refused the request (`status` too; `enroll`: refused); `http -o`: the download was aborted (nothing written) |
| 4 | Denied by you or by policy |
| 5 | Expired or timed out waiting for approval |
| 6 | Env mode: a script changed between the request and the run (`asb: script PATH changed after it was reviewed`); nothing was executed |
| 7 | **Ended** (sessions and plans share this): the session or plan expired, was closed, revoked, used up, or is unknown (also: lost to a broker restart). `asb` prints the kind. Stop; a new one needs the human again |
| 8 | **Refused by the approved scope** (sessions and plans share this): a call outside the session's hosts, methods or call cap, a missing `{{session.NAME}}`, or a plan call that matches no rule. Never turned into a prompt; do not retry it as is |
| 9 | **Retry later** (plans): rate or in-flight limit; `asb` prints `retry_after_s` |
| 10 | **Could not reach the server** (`exec`): nothing ran and, before approval, nobody was asked. `asb` prints the reason and a hint; try `asb ssh-agent -- ssh USER@HOST` if your machine can reach it |
| 22 | `http`: the upstream answered with status 400 or more (body still printed) |
| other | Env mode returns the wrapped command's own exit code |

## Teaching an agent to use it

The quickest way is `asb agent-setup` (next section). To do it by hand instead:
the CLI documents itself (`asb guide`), so an agent needs only a pointer. Add
this to the agent's instructions: `~/.claude/CLAUDE.md` for Claude Code,
`AGENTS.md` in a repository for agents that read it, or the equivalent for other
tools. Do not put your broker's URL or key in a public repository.

    ## Credentials

    Never read credential files (for example ~/tokens) or hunt for API keys. Use the
    secret broker CLI, `asb`, which is on PATH:
    - `asb which HOST|URL` / `asb list` find the credential and its {{VAR}} names (no approval).
    - `asb http NAME METHOD URL -H 'Authorization: Bearer {{VAR}}'` makes the call;
      the value never reaches you.
    - To run something on another machine use `asb exec NAME HOST -- cmd`, not ssh
      (`asb help exec`; exit 10: the broker cannot reach that server, nothing ran:
      follow the hint it prints).
    - Need root on this machine? `asb sudo -- /full/path/cmd args`: the human approves
      the exact command. Never use root ssh, plain sudo or ask for a sudo password.
    - Every use asks the user to approve. A denial or timeout is final: stop and
      tell them what you needed.
    - Run `asb guide` for the full manual (store/update, exit codes).

### `asb agent-setup`

    asb agent-setup [--agent claude|codex|copilot|all] [--scope user|project] [--dry-run] [--remove]

Installs a short block (about 12 lines, no names or hosts, pointing at `asb guide`) into the
instruction files of the coding agents on this machine. It is local only: it makes no broker
call, never reads `client.json` and never prints the client key.

| Agent | `--scope user` (default) | `--scope project` (current directory) |
|---|---|---|
| `claude` | `~/.claude/CLAUDE.md` | `./CLAUDE.md` (or `./.claude/CLAUDE.md` when only that exists) |
| `codex` | `$CODEX_HOME/AGENTS.md`, default `~/.codex/AGENTS.md` | `./AGENTS.md` |
| `copilot` | `$COPILOT_HOME/copilot-instructions.md`, default `~/.copilot/copilot-instructions.md` | `./.github/copilot-instructions.md` |

- Without `--agent` it auto-detects agents (config directory, program on PATH, or for project scope
  an existing file), prints what it found, and only creates files in directories that already
  exist. With `--agent NAME` or `all` it also creates missing files and directories. Exit 1 when it
  finds no agent.
- The block sits between `<!-- asb:agent-setup begin vN -->` and `<!-- asb:agent-setup end -->`. A
  re-run replaces just that span in place (so a newer `asb` upgrades an older block); text outside
  the markers is never touched. Line endings (LF or CRLF) follow the file.
- Symlinks fail closed. With `--scope project` a target whose resolved path is outside the current
  directory is refused (a cloned repository cannot redirect the write). With `--scope user` a
  symlinked file (dotfile setups) is written through, the resolved path is always shown
  (`PATH -> RESOLVED`, also in `--dry-run`), and a resolved target that is not a regular file or
  whose directory is not owned by you is refused. Temp and backup files are created exclusively
  next to the resolved target and never follow a symlink.
- `--dry-run` prints a unified diff and writes nothing. A file that changes is first copied to
  `FILE.asb-bak-YYYYMMDDHHMMSS`; unchanged files are not rewritten or backed up.
- `--remove` deletes only the block (and the blank line the install added before it).
- It refuses, exit 2 and writing nothing for any target, when a marker is damaged (begin without
  end, end without begin, duplicates, wrong order), the file is read-only, not UTF-8, a directory or
  a dangling symlink. Fix the file by hand and re-run.
- The block also tells the agent what to do when `asb` says an update is available (ask the human first; see
  `asb version`).
- Open: `asb status` does not yet warn about an outdated block; compare the `vN` in the marker.

Verified instruction-file locations (checked 2026-10-21 against the vendors' docs):

- Claude Code (<https://code.claude.com/docs/en/memory>): user `~/.claude/CLAUDE.md`; project
  `./CLAUDE.md` or `./.claude/CLAUDE.md`; also `./CLAUDE.local.md`. All files found from the working
  directory up are concatenated (nearer ones last), not overridden. An `AGENTS.md` is read only when
  there is no `CLAUDE.md` above the working directory.
- Codex CLI (<https://developers.openai.com/codex/guides/agents-md>, now served from
  learn.chatgpt.com): global `$CODEX_HOME/AGENTS.md` (default `~/.codex`), but a non-empty
  `AGENTS.override.md` in that directory replaces it (agent-setup prints a note if one exists);
  project `AGENTS.md` from the repository root down to the working directory, concatenated with the
  nearest last, capped at 32 KiB in total. Restart Codex after changes.
- GitHub Copilot CLI (<https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-custom-instructions>):
  repo `.github/copilot-instructions.md`; user `$HOME/.copilot/copilot-instructions.md`
  (`COPILOT_HOME` replaces `~/.copilot`). User and repo files are merged with no defined precedence.
  Takes effect in a new session.

Not verified: a user-level file for Copilot in VS Code or other IDEs (GitHub documents only
personal instructions set on github.com for Copilot Chat there, which a local file cannot set;
the SSMS docs name `%USERPROFILE%/copilot-instructions.md`, not checked here). The Copilot target
is therefore the CLI's file. Behaviour was not tested against the real agents, only the documented
paths.

Two further steps make it stick:

- **Remove the alternatives.** Delete plaintext token files and standing keys once
  their values are in the vault. Anything the agent can read without asking
  bypasses the broker. (See "Threat model" in [reference.md](reference.md).)
- **Deny file access** to the old locations in the agent's own permission
  settings, where the tool supports it.

When a new credential is needed, prefer `asb request-credential`: you type the value on the
approval page and the agent never sees it. (`asb store` also works if the agent already holds the
value; it goes through stdin and the audit log records the operation, never the value.)

## Several machines and several users

Every machine needs its own credential (the broker has no shared key):

    asb enroll --name build-box --url https://asb-api.example.com

`asb enroll` makes a random 256-bit secret on this machine, sends the broker only a hash of it,
prints a confirmation code such as `K4QZ-7MWD`, and waits. On the approval page a card appears
(name, the `user@host` the machine claims, the address it came from, the same code). **Compare the
code with your terminal and press Approve only if they match and you started it; Deny anything you
did not start.** On approval `asb` writes `~/.config/secret-broker/client.json` (`url` and the new
secret as `key`, mode 0600) and checks that it works. The secret is never printed, never sent
while enrolling and never an argument. No key is copied by hand.

- `--name` is the client's name (lowercase letters, digits, `- _ .`, up to 32; default: this
  host's name). You may change it on the card. `--url` defaults to `SECRET_BROKER_URL` or the
  `url` already in `client.json`.
- An existing `client.json` that holds a key is replaced only with `--force`, and is first copied
  to `client.json.bak-<time>`. If the broker rejects the new key the old file is put back.
  `SECRET_BROKER_KEY` in the environment overrides the file: unset it.
- Exit codes: 0 enrolled, 4 denied, 5 expired (the card lives 10 minutes by default), 3 refused
  or unreachable (a name already waiting, too many pending, enrollment off), 2 usage.
- The **Clients** tab lists every client as one compact row (state icon, name, last seen, the `asb` version it
  runs with an upgrade icon when it is out of date, rules count); a pop-over per client shows the rest and can
  rename, **disable**, revoke and remove it. Revoking takes effect on the next request (`asb` then says `this
  client has been revoked; run asb enroll`), denies the client's waiting requests and deletes its own rules, and
  cannot be undone. Disabling is reversible: every request is refused (`this client is disabled`, HTTP 403)
  without asking you, and its rules are kept for when you enable it again.
- Every request now shows the **authenticated client** (verified) next to the `user@host` text
  the client typed (unverified), in cards, history, request details and the audit log.
- A key that is not an enrolled client's, such as the old shared key, gets `bad client key` (exit 3): run
  `asb enroll` on that machine. Approvals always come from the one `allowed_user` signed in through your SSO,
  whichever machine asked. Details: [reference.md](reference.md#clients-per-client-credentials-and-enrollment).

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `no broker config` | `client.json` is missing or malformed, or the environment variables are not set |
| `cannot reach broker` (exit 3) | Wrong URL, TLS name mismatch, or the client API is not routed |
| `unknown secret name` | Not in the broker's collection (or hidden with `{"disabled": true}`); run `asb list` |
| `no credential available for HOST` (exit 1) | No secret lists that host in `allowed_hosts` |
| Waits and then exit 5 | No notification arrived or nobody approved; open the approval site, check Settings |
| Notification arrives but a click does nothing | Allow the browser's notifications in the operating system settings, and see Web Push in [reference.md](reference.md) |
