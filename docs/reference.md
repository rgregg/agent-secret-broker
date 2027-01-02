# Reference

How the broker works, in detail. For installing and configuring it see
[setup.md](setup.md); for the command line and agent integration see
[cli.md](cli.md).

## Using credentials: modes

    asb list [--json]             what credentials exist? name, vars, hosts
    asb which HOST|URL            is a credential available? (no approval, no push)
    asb http NAME METHOD URL [-H 'K: V']... [-d BODY | -d @file | -d @-]
    asb http NAME METHOD URL ... --session ID     inside an approved http session (see "HTTP sessions")
    asb NAME[,NAME] -- command args...
    asb exec NAME HOST [--user U] [--port P] [--timeout S] -- command args...   the broker runs it over SSH (see `docs/cli.md`)
    asb guidance propose FILE|- | --from-dir DIR   propose risk guidance for a human to review
    asb help COMMAND              usage + example for one command
    asb guide                     manual for agents: workflow, {{VAR}}, approvals, exit codes

- **`http` (enforced).** The broker makes the call itself, only to the secret's
  `allowed_hosts`, never follows redirects, and masks the secret in the response.
  A call with several credentials (`asb http a,b ...`) goes only to a host that
  **every** one of them allows; the refusal names the credential(s) that do not
  (`host H is not allowed for b (a call with several credentials needs every one
  of them to allow the host; ...)`).
  `{{VAR}}` placeholders are substituted inside the broker in the URL, headers
  and body. The value never leaves the broker. A response over the 1,000,000-byte
  in-memory cap, or one that must arrive byte for byte, is streamed with `-o FILE`;
  a binary body arrives exactly (`body_b64`). See
  [Responses](#responses-one-masking-rule-binary-bodies-and-downloads). Only `{{UPPER_SNAKE}}` credential
  variables and `{{session.NAME}}` are placeholders; any other `{{ ... }}` (a Jinja
  template, say) is sent as written, and `{{{{` writes a literal `{{`.
- **env (advisory).** The value is released to the requesting host and injected
  into the command's environment. The command shown in the prompt is what the
  client *said* it would run; approve it only if it looks right.
  - **Script contents.** If the command runs a script file, the client adds a
    `scripts` list to the env request (see `asb help run`, docs/cli.md for what it
    looks for and its limits). Each entry is exactly one of
    `{path, size, sha256, text, truncated}`, `{path, unreadable}` (`missing`,
    `binary`, `permission`, `too_large`, `refused`) or `{stdin: true}`. The broker
    rejects (400) more than 3 entries, unknown keys, a path that is not 1-300
    printable characters, a non-integer `size`, a `sha256` that is not 64 hex
    digits, `text` over 32 KB or non-boolean flags, and `scripts` on any mode other
    than env. It removes control characters other than newline and tab and
    scrubs obvious secrets (`secret_broker/scripts.py`) before storing the entries
    on the request. The card and the `/a/<nonce>` page show a collapsed
    **Script contents (reported by the client)** section: path, size, the whole SHA-256
    (what an auto-approve rule's `script_sha256` pins),
    a notice when only the start is shown, and the text in a scrollable monospace
    box, all HTML-escaped; unreadable and stdin entries show as plain notes. Script
    text is never put in a notification (push, Telegram, ticker, Home Assistant) or in
    the audit log. The audit `requested` event gets only `script_paths`,
    `script_sha256`, `script_sizes` and `script_markers` (marker classes), which the
    audit API returns because they describe the agent's own request. The history
    pop-over shows path, size and short hash, and the (already scrubbed) text from the
    separate, short-lived request-details store (see
    [Request details](#request-details-headers-and-body)), cut to
    `request_details.max_script_bytes`. All of this is advisory: the client chooses what to
    send. The client re-hashes the scripts before running them and exits 6 if one
    changed.

### SSH keys: the broker signs, the key never leaves

A secret can be an SSH private key. It is never released or substituted into a
request; instead `asb ssh-agent` serves the ssh-agent protocol on a private local
socket, and every signature ssh asks for becomes a broker request (mode
`ssh_sign`) that you approve like any other.

    asb store deploy --ssh < ~/.ssh/id_ed25519                      # moves the key in
    asb ssh-agent -- git push                                          # one approval per login
    eval "$(asb ssh-agent)"                                            # or keep an agent running

- **Stored as a Bitwarden SSH key item** (item type "SSH key", with private key,
  public key and fingerprint), so the Bitwarden apps show it as one. `store --ssh`
  creates that item and its metadata, `{"ssh": true, "ssh_public_key":
  "ssh-ed25519 AAAA...", "vars": {"DEPLOY_SSH_KEY": {"field": "private_key"}}}`,
  deriving the public key from the value. An SSH key item you add to the broker's
  collection yourself is adopted automatically, signing-only. `asb list` shows the
  key with no variables, and `list`/`which` expose only the public half.
- **Always on.** Run one long-lived agent on a fixed socket and point ssh at it, so
  `ssh`, `git` and `scp` use the broker's keys with no environment setup. Each
  login still waits for your approval.

      # ~/.config/systemd/user/asb-ssh-agent.service
      [Unit]
      Description=asb SSH agent (keys stay in the secret broker)
      [Service]
      ExecStart=%h/.local/bin/asb ssh-agent --socket %t/asb-agent.sock
      Restart=on-failure
      [Install]
      WantedBy=default.target

      # ~/.ssh/config  (%t is $XDG_RUNTIME_DIR, usually /run/user/UID)
      Host *
          IdentityAgent /run/user/1000/asb-agent.sock

  Enable it with `systemctl --user enable --now asb-ssh-agent`. `--socket` replaces
  a stale socket, refuses to start over a live one, requires a directory only you
  can write to, and removes the socket on stop.
- **Naming the server from the long-lived agent.** A bare agent has no command line
  to read a destination from. OpenSSH 8.5+ runs `KnownHostsCommand` before it
  authenticates, so `asb ssh-agent hint %H %p %f` can tell the running agent "a
  connection to `nas.lan:22` was offered host key `SHA256:…`". It prints nothing and
  always exits 0, so ssh's own host key checks never change. When a sign request's
  verified final-hop session bind has that host key (within 30 seconds), the agent
  sends `suggested_dest: "nas.lan"` with it. The match is on the host key, so two
  parallel logins cannot swap names, and an earlier hop of a forwarded chain gets
  nothing. `asb ssh-agent --socket PATH --install-config` appends this to
  `~/.ssh/config` once (and refuses an ssh older than 8.5, which would reject the
  unknown option):

      Host *
          IdentityAgent /run/user/1000/asb-agent.sock
          KnownHostsCommand /home/ryan/.local/bin/asb ssh-agent hint --socket /run/user/1000/asb-agent.sock %H %p %f

  The card shows the suggestion as unverified until you save it (see Server names
  below).
- Only unencrypted OpenSSH-format ed25519, ECDSA and RSA (2048+ bits, SHA-2
  signatures only) keys are accepted: the broker is what protects the key, so
  there is no passphrase to type. Remove a passphrase from a copy with
  `ssh-keygen -p -N '' -f COPY` before storing it, then delete the on-disk key.
- An update must carry the same key (same public key); a different key is a new
  credential.
- **What the prompt tells you about the server.** An SSH login signature carries
  the account name and a session id but not the host, so the broker gets host
  identity from two layers, shown on the approval card, in the notification and in
  the history pop-over:
  - *Server (verified).* OpenSSH 8.9+ sends `session-bind@openssh.com` to the
    agent before authenticating: the server's host key and that host key's
    signature over the session id. `asb ssh-agent` accepts it (it replies
    `SSH_AGENT_SUCCESS`; any other extension, or a malformed bind, gets
    `SSH_AGENT_FAILURE`, which OpenSSH treats as "agent does not support it") and
    remembers it per agent connection, as an ordered chain (up to 16, each with
    its forwarding flag). The broker checks every signature (ed25519, ECDSA
    P-256/384/521, RSA with SHA-2 or legacy SHA-1 host keys) and that the session
    id inside the userauth data being signed is the one of the **last** bind
    (the connection actually being signed for). A match against only an earlier
    bind is shown as
    "Server identity not verified"; a chain that matches no bind at all (a bind
    replayed from another connection) is refused (`ssh_sign_refused`, reason
    `session_mismatch`). The card reads `Server: SHA256:... (ssh-ed25519)`, plus
    `known as host1, host2` when the key's `ssh_hosts.known_hosts` lists that
    fingerprint. The first line of the card, the notification and the request history is a plain
    sentence built from those facts: "Log in to openclaw-linux.lan (192.168.42.127) as 'ryan'" (the
    machine's names come only from `known_hosts` for the verified host key; a destination the client merely
    claimed is labelled "name given by the client, not verified", and a server with no known name says so). The
    fingerprints and the signed text sit below it under "Technical details". What this proves: the other end of that session holds that host
    key. It does not prove the login is going to the host you expected. git over
    ssh binds too.
    If any bind in the chain has `is_forwarding` set, the key is being used from a
    remote host: the card shows "Agent forwarded through: hop -> hop" with each
    hop's fingerprint, name and flag, and "Agent forwarding: this key may be used
    from the remote host".
  - *Host key in the signed login (host-bound auth).* OpenSSH 8.9+ against a
    server that also supports it (OpenSSH 8.9+ servers do) signs logins with the
    method `publickey-hostbound-v00@openssh.com`, whose signed data ends with the
    server's host key. The server rejects the login if that is not its own key, so
    the signature is only usable at that host. The card shows it as "Server (host
    key in the signed login data)" and "log in over SSH as 'user' to server
    SHA256:...". It needs no session-bind (but is still client-supplied bytes, so
    it is a different label from a bind-verified server). When both exist they must
    agree, otherwise the request is refused (`host_conflict`). Plain `publickey`
    (older client or server) carries no host: "host not shown by SSH". Data that is
    neither an SSH login nor SSHSIG is described as "N bytes of unrecognised data".
  - *Destination (claimed).* With `asb ssh-agent -- <command>` the client reads the
    destination from the command line (`ssh [-l/-p/-J/-o HostName=...] [user@]host`,
    scp/sftp `user@host:path` and `-P`, `rsync -e 'ssh -p N'`, git `ssh://` and
    `user@host:path` remotes; remote-only arguments, never a subprocess) and sends
    `user@host:port` with each sign request. If it cannot tell confidently
    (no remote operand, two different hosts, `git push` with a configured remote,
    anything odd) it sends nothing. The card says "Destination (claimed by the
    client)": ssh_config can rename hosts and any script can lie, so treat it as a
    hint. A bare `eval "$(asb ssh-agent)"` has no command, so there is no claim.
    With `-J`, the claim is the final host (`(via jump)` is appended) and the
    jump hop's own login shows that same claim; the verified Server line tells
    the two apart.
  - Not verified (old OpenSSH or server, a non-ssh client, a failed bind, no
    host-bound auth): the card says "Server identity not verified". Commit signing (SSHSIG) has no server.
  - The key is still never released and signing stays rated HIGH whatever the
    model says; the deterministic summary input includes the server and
    destination lines.
- **Restricting a key to servers: `ssh_hosts`.** Add an optional object to the key
  item's `broker` metadata (the vault item is the only place; there is no
  separate catalog):

      {"ssh": true, "ssh_public_key": "ssh-ed25519 AAAA...",
       "vars": {"DEPLOY_SSH_KEY": {"field": "private_key"}},
       "ssh_hosts": {
         "known_hosts": ["web.example.com,10.0.0.5 ssh-ed25519 AAAA..."],
         "allowed_hosts": ["web.example.com", "SHA256:abc..."],
         "allow_forwarded": false}}

  `known_hosts` (up to 200 plain known_hosts lines, 2 KB each) maps host key
  fingerprints to names for display; copy lines from `~/.ssh/known_hosts`
  (`ssh-keyscan -t ed25519 web.example.com` works). Hashed entries (`|1|...`),
  wildcards, `!negations` and `@markers` are ignored, bad lines too; `[h]:2222`
  names appear as `h:2222`. `allowed_hosts` (up to 50) is a list of names from
  `known_hosts` or `SHA256:` fingerprints. When it is set, a signature is refused
  (HTTP 403, audit `ssh_sign_refused` with reason `host_not_allowed`,
  `host_unverified`, `host_forwarded`, `host_conflict`, `bind_invalid` or `session_mismatch`) unless a verified bind proves the
  server is on the list (by the bind-verified key or by the host key in a host-bound
  login), so an unbound request (old OpenSSH or server, plain `publickey`, failed
  verification, commit signing) is refused: it fails closed. A request whose bind
  chain shows agent forwarding is refused (`host_forwarded`) unless
  `"allow_forwarded": true`; then every hop's host key must also be on the list. A
  bind that disagrees with the host key in the login data is `host_conflict`. If the
  connection sent any session bind that fails verification (or is malformed, or the
  chain exceeds 16 and the agent flags `bind_overflow`), forwarding cannot be ruled
  out: the host key in the login data is then ignored and the request is refused
  as `bind_invalid` regardless of `allow_forwarded`. Without `allowed_hosts` it
  proceeds as "Server identity not verified (the connection sent an invalid session
  bind)". The login data's host key is used only when the connection sent no binds. When it is not set, requests
  proceed as before with whatever identity information exists. An empty list is a
  config error (name the field), not "allow everything". Neither `ssh_hosts` nor
  its contents appear in `list`, `which`, `status`, or the agent's audit view;
  the refusal message does not say what is allowed.
- **Editing `ssh_hosts` on the credential's Policies page.** The policy lives in the key item's
  `broker` metadata (vault field `ssh_hosts`) and is edited from the key's **Policies** page
  ("SSH host policy"): a card with a **Known hosts** box (one
  plain known_hosts line per line, pasted from `~/.ssh/known_hosts`; hashed `|1|`
  entries are unsupported and listed as ignored), an **Allowed hosts** box (one host
  name or `SHA256:` fingerprint per line; empty means no enforcement) and an **Allow
  forwarded agent** checkbox. A badge shows `Enforcing: N allowed hosts` or `Not
  enforcing`. The saved card lists each known_hosts line's names, key type and SHA256
  fingerprint (copy fingerprints into Allowed hosts), lines that were ignored with the
  reason, and Allowed hosts entries that cannot match (`unknown name`, or `will only
  match by fingerprint`). `POST /policies/ssh_hosts` (fields `secret`, `known_hosts`,
  `allowed_hosts`, `allow_forwarded`) has the same SSO, trusted-peer, CSRF and Origin
  checks as the other policy forms and a 1.5 MB body limit (413 above). It runs the
  same validator as catalog load (plus: no control characters, `SHA256:` entries need
  43 base64 characters, names are letters/digits/`._:-`), so the editor cannot write
  something the loader rejects; any error refuses the whole save (400, nothing
  changed). The change takes effect on the next sign request, without a restart.
  Emptying both boxes and clearing the checkbox removes the key. Safety rails, enforced
  by the server: lowering enforcement (clearing Allowed hosts, or turning on Allow
  forwarded while enforcing) needs the "I understand this reduces enforcement" box,
  which appears on the refused form; an Allowed hosts list in which no entry can ever
  match (all names that no known_hosts line gives to a key, no fingerprints) is refused
  as locking the key out unless "Save anyway" is ticked; after a save that enforces, the
  page reminds you that unbound clients (old OpenSSH, git commit signing) are refused.
  Audit: `ssh_hosts_changed` (secret, user, peer, client_ip, `known_lines`,
  `allowed_entries`, `allow_forwarded_old/new`, `enforcing_old/new`, 12-character
  `old_sha256`/`new_sha256` of the policy; never names or keys),
  `ssh_hosts_change_refused` (`reason`: `invalid`, `needs_confirmation`, `lockout`,
  `not_ssh_key`) and `ssh_hosts_change_failed`. The vault item also gets
  `ssh_hosts_changed: {by, at}`. All three events are hidden from the agent audit API.
- `approval: allow` on an SSH key auto-approves signing (its default `auto_modes`
  is `ssh_sign`), subject to `risk.auto_approve_max` like every other mode. SSH
  requests are rated HIGH, so this only releases a signature when
  `auto_approve_max` is `high`. Host-level refusals (`ssh_hosts.allowed_hosts`,
  unverified or forwarded connections) still apply first. The credential-level
  "Always" button is never offered for an SSH key; set `approval` in the
  vault item yourself. To allow ONE server without that, use a standing host rule
  (next).

#### Server names (the server directory)

An SSH card names the server from, strongest first: the **pinned** names (a known_hosts
line on this key gives the verified host key), the **saved** names in the broker's server
directory, a **suggestion** from the client (`claimed_dest` from `asb ssh-agent -- CMD`,
or `suggested_dest`), shown as "name given by the client, not verified", and otherwise the
fingerprint. The directory is a broker-wide table keyed by host key fingerprint
(`servers.json` beside the audit log, mode 0600). On first start it is seeded from every
key's known_hosts lines. It holds **labels only**: no rule, grant, pin, `allowed_hosts`
entry or SSH host rule reads it, and losing the file loses names, never access.

- **Save this name.** When the server proved its host key and the client suggested a name
  the directory does not have for it, the card (dashboard or link page only, never a notification button or app)
  offers to save it with the decision, approve or deny. (An app's full view at API level 5 only moves a saved name
  with the key when it replaces a changed host key: `exec_host: "replace"`.) The
  name can be edited. Saving needs the tick "I compared the fingerprint". Names are ASCII
  host names (letters, digits, `.`, `-`) or IP literals, lower case; anything else (Unicode
  lookalikes, `_`, wildcards, a port) cannot be saved, and a suggestion that fails is shown
  with non-ASCII spelled out as `<U+XXXX>`. A verified server with a name already gets
  "Also call it NAME". No verified host key (plain publickey, SSHSIG, a broken bind
  chain) means nothing is offered.
- **Mismatch.** A suggestion naming a server saved under a different host key gets a red
  banner ("this is what a reinstalled server looks like, and also what a
  man-in-the-middle looks like") and the headline says the host key does not match.
  Ticking "This is NAME now (rekeyed)" moves the name to this key and marks the old entry
  `replaced_by`. Leaving it unticked keeps the saved name. Neither changes a pin, rule or
  allowed server. A suggestion that any key's known hosts **pin** to a different host key gets
  the red banner too, with nothing to tick: a label never contradicts a pin (change the pin on
  the credential's Policies page if the server was reinstalled), and an edited name pinned
  elsewhere is refused (`server_name_refused`).
- **Policies tab, Servers.** Lists every saved name with its host key, addresses and who
  saved it; each name can be removed (`POST /policies/servers/remove`, CSRF and SSO
  checked).
- **Audit** (all hidden from the agent audit API): `server_name_saved`,
  `server_name_added`, `server_name_replaced` (`old_fps`), `server_name_removed`,
  `server_name_refused`, `servers_seeded`, `servers_file_corrupt`,
  `servers_file_write_failed`. `requested` for `ssh_sign` gains `suggested_dest`.

#### Machine names (the machine list)

The machine list names the machines behind IP addresses, host names and SSH host keys, so a card, notification and
history entry say **frigate-server-v2 (10.0.1.175)** instead of a bare address. It is used wherever a host or peer
appears: the machine a request came from ("Connected from NAME (IP)"; `sudo` runs there, so its card and notification
use it too), the target of `exec`, and the server of an `ssh_sign` login. A host key name in it wins over an address
name. It is a broker-wide table (`machines.json` beside the audit log, mode 0600) of entries
`{"name", "addresses": [...], "fingerprints": [...], "note"}`: a name is 1 to 64 ASCII letters, digits, spaces,
`.`, `_` or `-` (case kept); an address is an IP literal or a host name (lower case, no port or user); a fingerprint
is `SHA256:...`. An address or key names one machine: saving it on another moves it. It holds **labels only**: no
rule, grant, pin, `allowed_hosts` entry or SSH host rule reads it, and losing the file loses names, never access.
An SSH login still says which names are verified (pinned, saved by host key) and which are the client's suggestion.

- **Who writes it.** Only the approver: the dashboard's Policies page (section Machines: add, change, rename,
  remove, import a JSON list) and the approver app (`/v1/approver/machines`, below). An agent can read it
  (`GET /v1/machines`, `asb hosts list`) and only **propose** names (`POST /v1/machines/propose`,
  `asb hosts import|set`): a proposal waits on the Policies page, showing each entry as new, adding addresses or
  already listed, until the approver applies or discards it. At most 5 proposals wait at once (429 after that).
- **Unnamed addresses.** A card shows an unnamed IP address with its reverse DNS name when one resolves, set apart
  in small muted text and marked unverified ("10.0.0.9 (reverse DNS: printer.lan, unverified)"). A PTR record says
  whatever its zone's owner says, so the name is shown only when it is forward-confirmed (it resolves back to the
  address) and never when it reads like one of your names (it equals or starts with a saved name or a listed host
  name, or equals a listed address). Lookups run in the background with a 2 s limit, are cached for an hour and are never
  waited on. Next to it is a **Name this machine** link that opens the Policies page's form with the address (and a
  verified host key) filled in.
- **Reviewing a proposal.** Every entry is shown in full (addresses, host keys, note) and Apply applies exactly
  those. An entry that would move an address or host key away from a machine you named is flagged
  ("takes 10.0.0.5 from nas"), with a count above the table.
- **Import.** The dashboard, the app and `asb hosts import` take a JSON list, or `{"machines": [...]}`, of up to
  2000 entries (`address`, `ip` or `host` are accepted for a single address). A new name is added; a listed one gets
  these addresses and keys added to its own. Invalid entries are skipped and listed.
- **Audit** (all hidden from the agent audit API): `machine_saved` (`created`, `renamed_from`, `moved_from`),
  `machine_removed`, `machines_imported` (`added`, `updated`, `unchanged`, `source` `import` or `proposal`),
  `machines_proposed`, `machines_proposal_discarded`, `machines_file_corrupt`, `machines_file_write_failed`; each
  with the user and `channel` (`dashboard` or `app`). `requested` gains `peer_machine` and, for `exec`, `machine`.

#### Standing per-host rules: `ssh_rules`

A rule says "this key may log in to this server as this account without asking".
It is exactly **credential + verified host key fingerprint + account** (no
wildcard accounts; one rule per account). Rules live in the key item's `broker`
metadata (vault field `ssh_rules`, so they survive restarts and redeploys) and are
validated when the catalog loads like the rest of the metadata: a bad shape makes
the secret invalid and the message names the field (`ssh_rules[2].fp`).

    "ssh_rules": [
      {"id": "3fa9c1d2", "fp": "SHA256:...43 characters...", "user": "deploy",
       "host": "web.example.com", "by": "ryan", "at": "2026-10-19T16:00:00Z",
       "expires_at": null}
    ]

| Field | Meaning |
| --- | --- |
| `id` | short random id (4-16 of letters, digits, `-`, `_`), unique in the list |
| `fp` | the server host key fingerprint, `SHA256:` + 43 base64 characters |
| `user` | the account, 1-64 printable ASCII characters, no spaces; compared exactly (case-sensitive) |
| `host` | optional display label (up to 100 characters), taken from `known_hosts` when the rule is created; informational only, never matched on |
| `by`, `at` | who created it and when (UTC, `YYYY-MM-DDTHH:MM:SSZ`) |
| `expires_at` | optional UTC time, or `null` for never |

Unknown keys are rejected; at most 100 rules per key. Last-used time and use counts
are NOT written to the vault (its writes are rate limited): they live in
`ssh_rules_state.json` next to the audit log (atomic, mode 0600). A corrupt file
only loses those numbers (`ssh_rules_state_corrupt` audit warning).

**Matching** (all must hold, otherwise the request prompts exactly as before):

1. the request has a verified host identity: a valid session-bind chain whose last
   bind is for this login's session, or host-bound login data. Plain `publickey`
   logins, failed or invalid binds, mismatched chains and SSHSIG (commit signing)
   never match;
2. the chain has exactly one hop and no forwarding (a forwarded chain, or any
   chain with more than one hop, never matches a rule in this version);
3. the verified host key fingerprint equals the rule's `fp`;
4. the account inside the signed login data equals the rule's `user` exactly, and
   the login is for service `ssh-connection`;
5. the credential is the key that owns the rule;
6. the rule has not expired.

**Order.** All server-identity refusals (`allowed_hosts`, `host_unverified`,
`host_forwarded`, `bind_invalid`, `session_mismatch`, `host_conflict`) run first,
in `Broker.create()` before the request exists, so a rule can never release a
request they refuse. Removing a host from `allowed_hosts` therefore makes its
rules ineffective (they stay stored; the key's Policies page flags them). After the
assessment, `create()` checks a matching rule *before* auto-approval, grants and
the prompt. A matching rule releases the signature without a notification at
ANY `risk.auto_approve_max` (including `none`) and regardless of the HIGH rating
SSH requests carry: it is explicit human policy for exactly one server, like a
timed standing approval, and is audited as such (`approved` with `via: policy`,
`rule_id`, `decision_source: rule`; `ssh_rule_used`). If a grant, `approval:
allow` or a rule would each release a request, the audit shows the rule.
Everything else (other servers, other accounts, other keys) still prompts or is
released by grants / `auto_approve_max` as before.

**Always, for one script (run-with-secret).** (No card offers this since 2026-12-30; approvals made before keep
working, and an older page's post still makes one.) An env request that runs a readable
script offered a second chip, "Always, this script", next to Always. Plain Always
covers every command that uses the credential; the script-bound one stores
`scripts: {sha256: [...], command: "sh"}` in the standing entry and covers a later
env request only when it runs the same program (argv[0] base name) over exactly
those script texts. A changed script, another program, or a request with no
readable script (`bash -c ...`) is not covered and asks again (audited as
`grant_skipped` with `reason: script`). The risk ceiling still applies. The
the credential's Policies page shows the program and the first 12 hex digits of the hash.
Arguments to the script are not part of the binding.

**Creating a rule from the approval card.** (No card offers this since 2026-12-30: the card's **Always**, pinned to
the server's host key and the account, replaces it; see Standing approvals. Rules made before keep working, and an
older page's `approve_ssh_rule` post is still checked as below.) For a pending SSH login that is eligible
(verified direct server with a fingerprint and a readable account, no forwarding, no
invalid bind, a vault backend that can write metadata, fewer than 100 rules, and the
server on `allowed_hosts` when that is set) the "Automatically approve..." row has an
**Always: this host** chip on the dashboard card and on the `/a/<nonce>` page. Clicking
it opens a confirm step ("Always approve deploy@web.example.com with this key?", the
server name from `known_hosts` or else the short fingerprint) with an expiry select
(Never expires (default), 30 days, 90 days) and Confirm. The form value is
`approve_ssh_rule` (+ `ssh_rule_expiry`); the fingerprint and account always come from
the stored, verified request, never from the form. `Broker.decide_via(..., ssh_rule={"days": n|None})`
approves this request and creates the rule; only the `dashboard` and `link` channels
may (`Channel.may_create_ssh_rule`; push and ha get 403 and nothing changes). If the
request is not eligible, `ssh_rule_refused` is audited (`reason`: `not_eligible`, `cap`,
`backend`, `not_verified`, `forwarded`) and NOTHING changes: the request stays
pending (dashboard note, or a 409 page on the link). A duplicate (same fingerprint and
account) is a no-op that still approves. If the vault write fails after eligibility, the
request is approved once and `ssh_rule_change_failed` is audited.

**Credential Policies page: "SSH host rules".** Per SSH key a table: host label, short fingerprint,
account, created by/when, expires, last used and use count, and **Revoke**
(`POST /policies/ssh_rules/revoke`, fields `secret`, `rule`). An "Add rule" form takes a
server from the key's parsed `known_hosts` (or a `SHA256:` fingerprint), an account, an
expiry and a confirmation tick (`POST /policies/ssh_rules/add`, fields `secret`, `host`
or `fp`, `account`, `expires`, `confirm`), validated by the same code as the loader. Both
POSTs are guarded like the other policy forms (SSO identity, trusted peer, CSRF token and
same-origin check). A rule whose host is not on an enforcing `allowed_hosts` shows
"blocked by the allowed hosts list". Whoever can edit the vault collection or use the
credential Policies page can add rules: the same trust level as `approval`.

**Expiry.** Expired rules are ignored at match time, dropped lazily (the next matching
request triggers it) and by a 60 s sweep, and `ssh_rule_expired` is audited once.

**Audit** (all hidden from the agent audit API; none carries key material; the full
public-key fingerprint is recorded):

| Event | Fields |
| --- | --- |
| `ssh_rule_created` | `credential`, `host_fp`, `account`, `rule_id`, `rule_host`, `expires_at`, `created_by`, `channel` (`dashboard`, `link` or `policies`), `approver_peer`, `approver_ip`; `id` when made from a request |
| `ssh_rule_used` | request `id`, `credential`, `host_fp`, `account`, `rule_id`, `rule_host` |
| `ssh_rule_revoked` | `credential`, `host_fp`, `account`, `rule_id`, `created_by`, `revoked_by`, `peer`, `client_ip` |
| `ssh_rule_expired` | `credential`, `host_fp`, `account`, `rule_id`, `expires_at`, `created_by` |
| `ssh_rule_refused` | `reason` (see above, or `invalid`/`not_confirmed` from the Policies form), `credential`, who asked |
| `ssh_rule_change_failed` | `op` (`create`, `revoke`, `expire`), `error`, ids when known |
| `ssh_rules_state_corrupt`, `ssh_rules_state_write_failed` | `warning`, `error` |

**What the agent can and cannot see.** Nothing about rules: not in discovery,
`/v1/secrets`, `/v1/status`, request results, notifications or the agent audit API.
A rule-approved request looks like any other approved one (`approved` with null
`channel`/`approver`). History and the request pop-over (approver UI) show "Decided by:
standing SSH rule (auto-approved): account@host, rule <id>".

**Decisions** (issue #10): scope is host + account only (no wildcard accounts); rules
match on the verified fingerprint, never on names; a matching rule is released at any
`auto_approve_max`; no default expiry (never, revocable); git over SSH to a known host
key works through the same rules (it is a login; SSHSIG commit signing stays excluded);
a forwarded chain never matches in this version (no per-hop rules, so
`allow_forwarded` only relaxes the `allowed_hosts` refusal, not rules); a per-host
time-boxed variant is not built.

### Vault access: `backend.serve`

By default each vault read or write launches the `bw` CLI. Set
`"serve": true` in the `backend` block to use one long-lived `bw serve`
(127.0.0.1, random port, inside the container) instead: a request becomes a few
local HTTP calls (milliseconds, not seconds) and the access token is refreshed
only when it really expires, so a burst of requests cannot trip Vaultwarden's
login rate limit. Idle logout still locks the vault, stops the process and logs
out. In this mode items are matched by exact name (case-insensitive) or id; the
CLI's substring search can make a name ambiguous or collide with a longer one.

`bw serve` has no authentication of its own, so the controls are around it:
it listens only on 127.0.0.1 inside the container (nothing else runs there and
the port is not published), it is unlocked only while in use plus the idle
window, the master password and session key never cross the HTTP port (the
session goes in the child's environment), and the broker refuses to talk to it
unless the listener on that port belongs to the process it started. Anyone who
can already run code in the container could read the same state from the
persistent `/bw` volume.

### Local encrypted backend: `backend.type = "local"`

Instead of a vault, the broker can keep its items in one AES-256-GCM encrypted
file (no Bitwarden or Vaultwarden needed). Items have the same shape and
behavior as vault items, including `broker` metadata and auto-adoption.

    "backend": {
      "type": "local",
      "path": "/data/store.enc",
      "key_source": {"type": "file", "path": "/run/secrets/broker_store_key"},
      "idle_timeout": 300
    }

- `path` (required): the store file. `idle_timeout` (default 300; 0 = never):
  seconds after last use before the decrypted contents are dropped from memory.
- `key_source` (required): `{"type": "file", "path": ...}` or
  `{"type": "env", "name": ...}`. The value is a passphrase (run through scrypt)
  or a raw 32-byte key as base64; one trailing newline is trimmed. Prefer the
  file form: environment variables show up in `docker inspect` and `/proc`.
- A missing or unknown field stops the broker at startup, naming the field.
  A wrong or missing key does not: the broker stays up, the catalog is empty,
  and `store_unlock_failed` is audited (names and reasons only, never values).
- Audit events: `store_unlocked`, `store_locked` (idle), `store_unlock_failed`,
  `store_written`, `store_reloaded` (the file was changed by someone else).
- Create and manage the store with `python -m secret_broker.localstore` (below).
  A vault-free quick start is in [setup.md](setup.md#alternative-no-vault-the-encrypted-local-store).

#### What the store protects, and what it does not

Encryption at rest helps against a stolen disk, a leaked backup or snapshot, and
other local users reading the file. It does NOT help against anything that can
read both the store file and the key source while the broker runs (the same
user, root, a process in the container, anything that can `docker exec`). Run
the broker as its own user or container, mount the store and the key only into
it, and keep the agent's account away from both. The key must not live next to
the data: a key file on the same volume as the store protects against nothing
but casual browsing.

#### Store format and behavior

One file, header then body. The header is plain JSON (format version, cipher,
and the key wraps) and is the AEAD associated data of the body, so a changed
version, cipher or wrap makes the body fail to authenticate. The body is
`nonce || AES-256-GCM(JSON document) || tag`, with a fresh random nonce on
every write. A random 256-bit data key encrypts the body; each wrap holds that
key encrypted under a key derived from one passphrase (scrypt, `n` at least
2^15, 16-byte salt) or used directly (a raw 32-byte key, as base64). Changing
the passphrase or adding a recovery key re-wraps the data key only; rotating
the data key re-encrypts the body. Both remove the `.bak` generation, which
the replaced key would otherwise still open; backups and snapshots you made
earlier are yours to destroy. Item names and metadata are inside the
encrypted body.

- Writes take an exclusive `flock` on `<store>.lock`, re-read the file, apply the
  change and replace the file atomically (temp file in the same directory, fsync,
  rename, fsync of the directory). One `.bak` generation (the previous file) is
  kept. A crash or error at any step leaves the old file in place.
- The file's modification time and inode are checked on every read, so a
  restore, or a change made by the admin CLI, is picked up without a restart
  (`store_reloaded`). Two writers (broker and CLI) cannot lose each other's updates.
- The decrypted document lives in memory only and is dropped after
  `idle_timeout` seconds without use (`store_locked`); the next use reads the
  key source again and decrypts.
- A wrong or missing key, an unsupported version, or a damaged file raises a
  `BackendUnavailable` (`StoreError`) with a short reason (`wrong_key`,
  `key_missing`, `corrupt`, `unsupported`, `not_found`). The broker stays up with an empty
  catalog and requests fail with that clear error; it retries on the next
  refresh, so fixing the key needs no restart. A file that fails authentication
  is never overwritten (the error points at the `.bak`).
- Items are logins, secure notes or SSH keys, in the same shape as vault items
  (`username`, `password`, `notes`, `uris`, custom `fields`, nested `broker`
  metadata, `previous_value`). Items without `broker` metadata are adopted with
  `approval: prompt`, exactly as with a vault.

#### Admin CLI: `python -m secret_broker.localstore`

Runs on the broker host. Name the store and the key with `--store PATH` plus
`--key-file PATH` or `--key-env NAME`, or give `--config FILE` (a broker config
whose `backend` block is type `local`). Every command prints only item names,
shapes and counts, never a value; values are read from stdin or a hidden
prompt, never from the command line. The store is created with mode 0600 and
the CLI refuses to open one that group or others can read (key files only
warn, because secret mounts are often 0444).

| Command | What it does |
|---|---|
| `init` | Create the store. Generates a recovery key and prints it once (`--no-recovery` to skip). `--generate-key` creates `--key-file` with a fresh random key (it must not exist). Refuses an existing store without `--force` (the old file is kept as `.replaced`). |
| `list` | Names and shapes (`note notes broker`, `login username password`, ...). |
| `show NAME` | Kind, field names and the `broker` metadata; never values. |
| `add NAME` | Add a note (text from stdin or a hidden prompt), a login (`--kind login`: prompts, or `--json` with an object on stdin), or custom fields (`--field NAME`, prompted). `--meta FILE` sets the metadata, `--uri URL` a login URL. Never overwrites. |
| `set-meta NAME FILE` | Replace the item's `broker` metadata from a JSON file (`-` for stdin). |
| `delete NAME` | Delete (needs `--yes`, or type the name at a terminal). |
| `change-key` | Re-wrap the data key under a new passphrase or key (`--new-key-file`, `--new-key-env`, or a prompt). `--wrap recovery` replaces the recovery wrap instead. Update the broker's key source afterwards. Replacing a key removes the `.bak` (the previous file, which the old key still opens); earlier backups and snapshots still open with the old key. |
| `rotate-dek` | New data key; re-encrypts the contents. Other wraps are dropped unless you supply their keys (`--recovery-key-file/-env`), make a new recovery key (`--new-recovery`) or accept the loss (`--drop-other-wraps`). Removes the `.bak` too, because it holds the old data key and wraps. |
| `import-bw` | One-time copy from the broker's Bitwarden/Vaultwarden collection (`--bw-config FILE`, a broker config with a `bw` backend). Copies every login, secure note and SSH key in the collection, plus any item carrying `broker` metadata anywhere, with custom text fields and the metadata parsed into a nested object. Reads every copied item back from the store and compares before reporting success. Never changes the source. `--dry-run`, `--skip-existing`, `--overwrite`. Rotation history (`previous_value`) is not copied. |
| `import-env FILE` | One-time: each `KEY=value` line becomes a note named `KEY` with `approval: prompt` and a variable `KEY` (field `notes`). Prints a reminder to delete the file. |
| `export-names` | Names only, one per line. |

Day to day, `asb store` and `asb update` work unchanged against the local backend.

## Responses: one masking rule, binary bodies and downloads

What `asb http` hands the agent, whether the call is plain, `--session`, `--plan` or a WebSocket frame, with or
without `-o`. The rule is the same everywhere (`secret_broker/masking.py`); the connection method changes nothing.

### The masking rule

- **Only secret values count.** Every variable of the credential is secret except a login's `username` field and a
  variable whose metadata says `"secret": false` (a per-variable flag in the credential editor, for something like a
  `client_id` key inside a structured value). Bitwarden custom text fields are secret: tokens are often pasted
  into them. The proxy secret is always secret. A session's captured values and cookie-jar values are secret.
  An echoed username or a `"secret": false` value reaches the agent as it is. Clearing the secret flag on a
  variable is a widening in the credential editor (`secret_cleared`): the save needs the confirmation tick,
  because a value that was masked may now appear in a response.
- **Only spellings of 8 bytes or more count.** The raw value, each line of a multi-line value, and every derived
  spelling (JSON- and URL-escaped, HTML entities, base32, hex, base64 at its three alignments, with and without
  `Bearer `/`Token `/`Basic `) must be at least 8 bytes, counted as UTF-8 bytes. Case-folded spellings
  (an ASCII pass, plus a Unicode lower-case pass for text) and percent-decoded spellings count too: a text
  body, or any body containing `%`, is also checked once percent-decoded.
- **Partial matches at the edges.** A response that starts inside a secret (the upstream started mid-value) or is cut
  inside one has that fragment masked (text) or is refused (binary, download), at the 8-byte rule. Text keeps its
  older, stricter partial masking of 4 or more characters at the start of a body and at the cut; binary and downloads
  use 8 bytes, because a random 4-byte hit in a large binary is likely and would abort it for nothing.
- **Over budget.** Beyond 200 values, 2000 forms, 400000 summed form characters or 200000 occurrences the response is
  withheld whole (text: `*** (response withheld: too many credential values to mask it safely)`; binary and
  downloads: refused). It is never partly masked.

A secret shorter than 8 bytes (a short PIN) is therefore not masked if the upstream echoes it.

### Text and binary bodies (without `-o`)

The broker reads at most 1,000,000 bytes. A body that decodes as strict UTF-8 is text; anything else is binary.

| | what the agent gets |
|---|---|
| text | `{"body": "..."}`, credential spellings replaced by `***` |
| binary | `{"body_b64": "..."}`, the exact bytes. If any credential spelling occurs in it, or it starts or ends (at the cut) inside one, nothing is returned and the call fails with `credential_in_response` (audit `http_executed` with `refused: "credential_in_binary"`). A binary body is never altered with `***`. |

Both carry `truncated` (the upstream sent more than the cap) and `body_bytes` (the bytes delivered; for text this
counts the masked body, so `***` replaces the value's length). Headers are always masked as text. `asb` writes
`body_b64` decoded, raw, to stdout and prints `asb: response truncated at the broker's 1000000-byte cap; use -o FILE
for the whole body` on stderr when `truncated` is true; the exit code is still decided by the status.

A response with a `Content-Encoding` other than `identity`, or a `Transfer-Encoding` other than `chunked` (or
`identity`), is refused with `encoded_response`: bytes the broker cannot match are never passed on. Every header of
that name counts, repeats included. The broker never sends `Accept-Encoding`, so a well-behaved upstream does not
compress. Plain, session and plan calls fail the same way (`release failed: encoded_response`).

### Downloads (`asb http ... -o FILE`)

A body larger than the in-memory cap, or one that must arrive byte for byte, is streamed. The agent adds
`"download": true` to the `http` request (plain, `--session` or `--plan`; a `json:` capture is refused with it).
Everything up to approval is the same as for any call: the same card (which says "download (streamed to a file)"),
rules, policies and risk check.

1. **Ticket.** Approval makes no upstream call. The release stores a single-use ticket (32 random bytes, urlsafe
   base64, tied to the request and the client, live for `downloads.ticket_ttl_s`), and the agent's poll returns
   `{"status": "approved", "download": {"ticket": "..."}}` once (audit `http_download_ticket`, then `delivered` with
   `kind: "download_ticket"`). The ticket is never in an audit record, log or card.
2. **Pickup.** `GET /v1/requests/{id}/body` with `X-Client-Key` and `X-Asb-Ticket: <ticket>`. The broker redeems the
   ticket (constant-time compare; a wrong, reused, late or other client's ticket, or an unknown id, is a `404
   {"error": "unknown request"}`), re-reads the credential, builds the request exactly as an in-memory call would,
   sends it through the same destination guard, TLS policy and no-redirect opener, and relays the body. The
   upstream read timeout is 30 s per read, not for the whole transfer.
3. **Wire format.** HTTP/1.1, chunked:

        HTTP/1.1 200 OK
        Content-Type: application/octet-stream
        Transfer-Encoding: chunked
        Cache-Control: no-store
        Connection: close
        X-Asb-Upstream-Status: 200
        X-Asb-Upstream-Headers: {"content-type":"image/jpeg",...}

   `X-Asb-Upstream-Headers` is compact ASCII JSON of the upstream headers, masked as text, with `Set-Cookie` removed
   (a session's cookies go to its jar). It is capped at 32 KiB so that a stock HTTP client's header line limit is
   never hit; when the headers do not fit, entries are dropped and the object carries `"_truncated": true` (compare
   with `is True`; an upstream header may be called `_truncated` too). A session download also carries
   `X-Asb-Session: {"captured": [...], "missing": [...], "calls_left": N, "expires_in": S}`: the capture names
   (never values) and what is left of the session, as an in-memory session call reports them under `session`.
   A response that cannot have a body (`HEAD`, `204`, `304`) is relayed empty whatever its `Content-Length`
   says. An upstream 3xx, 4xx or 5xx is relayed as a
   body, its code in `X-Asb-Upstream-Status`. Chunks are at most 64 KiB and never empty. Memory stays flat: the
   body is never held whole and never written to the broker's disk.
4. **Scanning.** Every chunk goes through the stream scanner, which holds back enough bytes to see a spelling that
   straddles two chunks. A download is never masked, text or binary: the first credential hit aborts it. An upstream
   `206` or any `Content-Range` is treated as a cut (a partial at the end also aborts). The relay stops counting
   at `downloads.max_bytes`.
5. **Ending.** A clean end writes the terminating `0\r\n\r\n`. Any abort closes the connection without it, so the
   client never sees a clean end. The broker records the outcome (below) before the terminator on a clean end.

**Errors before the first body byte** are JSON with a fixed label, `Connection: close`:

| HTTP | body | when |
|---|---|---|
| 404 | `{"error": "unknown request"}` | ticket wrong, reused, late, another client's, or no such request |
| 413 | `{"error": "too_large"}` | the upstream's `Content-Length` is over `downloads.max_bytes` |
| 502 | `{"error": "release failed: <label>"}` | `connection` (also a destination the guard refused), `timeout`, `tls`, `dns`, `invalid request`, `vault`, `other`, or `encoded_response` |
| 403 | `{"error": "release failed: plan or client ended"}` / `"release failed: the request no longer matches the plan"` / `"this client was revoked"` | the plan, client or match was no longer valid at pickup |
| 404/410 | `{"error": <the fixed session text>, "code": <session code>}` | the session was gone at pickup (same codes as any session refusal) |

**The outcome.** The client cannot read a reason from a cut connection, and some HTTP clients report a connection
cut inside a chunk as a clean end, so the broker's record is authoritative. `GET /v1/requests/{id}?wait=N` on a
released download returns `{"status": "released", "download_outcome": {"outcome": "<label>", "bytes": N}}`, or
`"download_outcome": null` until the outcome is recorded and settled (the relay has released its plan slot or
session call, so a client that moves on never finds them still held). It long-polls (up to `wait`) while a ticket is
live, the download is running, or an outcome is not yet settled; a client given null asks again (`asb` polls up
to 3 times). A client keeps the file only when `outcome` is `complete` and `bytes` equals the bytes it received.

The closed set of outcomes:

| outcome | meaning |
|---|---|
| `complete` | every byte was relayed, with `bytes` exact |
| `credential_in_response` | the scanner found a credential spelling (or a partial of 8+ bytes at a cut) |
| `too_large` | over `downloads.max_bytes` (declared, or reached while reading) |
| `upstream_error` | the upstream read failed or ended early, or the vault read at pickup failed |
| `upstream_timeout` | an upstream read took over 30 s |
| `client_gone` | writing to the client failed or stalled for 30 s |
| `encoded_response` | `Content-Encoding` other than identity (or an unsupported `Transfer-Encoding`) |
| `revoked` | the plan, session or client was revoked or closed while it ran (a session ended for refusals counts) |
| `refused` | refused at pickup or when the upstream answered, before any body byte: the plan, session or client had ended, or the request no longer matched the plan (the 403 and 404/410 answers above) |

**Config.** `"downloads": {"max_bytes": 268435456, "ticket_ttl_s": 60}`, validated at startup naming the field.
`max_bytes` is 1,048,576 to 4,294,967,296 (default 256 MB); `ticket_ttl_s` is 10 to 600 (default 60). There is no
`enabled` switch: a download needs the same approval as any call.

**Plans and sessions.** The charge happens when the ticket is issued, as for an in-memory call: a plan reserves the
matched rule's use and its in-flight slot, and a session spends one call. The slot stays held until the relay
ends: the relay releases it first and only then settles the outcome, so a client that moves on at once never finds it
still taken. A ticket that is never
redeemed is abandoned at its expiry and gives the plan use and slot, or the session call, back. A download that
is refused at pickup before anything was sent upstream refunds in the same way. A session download applies the response's
header and cookie captures and updates the jar before the body is relayed; a `json:` capture would need the body and is
refused.

**Deadlines versus revoke.** A plan's or session's deadline, or a session that ran out of calls, does not cut a
download that has started: like any in-flight call it may finish after the deadline. A download whose plan or
session had already run out of time when the upstream answered (the headers arrive late) is refused, as an in-memory
call would be. A human revoke or close, a revoked client, or a session ended by the broker for misbehaviour cuts a
running download at the next chunk (outcome `revoked`), also when the plan or session had already ended: no byte
read after the revoke is relayed. `RUNNING_CEILING_S` (6 hours) bounds a running download: its request is kept
for the outcome lookup at most that long.

**Audit** (never a body, ticket or header value):
`http_download_ticket` (`ticket_ttl_s`), `delivered` (`kind: "download_ticket"`), `http_download_started`
(`upstream_status`, `content_length` when declared) and `http_download_finished` (`outcome`, `bytes`, `duration_ms`).
A credential hit is `outcome: "credential_in_response"` in the log and in the request's history; there is no notification
for it. An in-memory binary refusal is `http_executed` with `refused`. The agent's own `GET /v1/audit` shows all of
these. The relay runs on the client API's handler thread and holds no broker lock while it transfers, so the watchdog
never sees a long download as a hang.

### WebSocket frames

The same rule applies to a session's frames (see [WebSocket sessions](#websocket-sessions-the-broker-holds-the-connection)):

- A text frame is masked as above, and across frames: the end of a message that may still become the start of a secret
  (a prefix of 8+ bytes of any spelling, literal or percent-encoded) is held and joined to the next.
- A binary frame arrives as `{"seq","type":"binary","bytes":N,"b64":"..."}`, the exact bytes. If it holds a credential
  spelling, or starts or ends inside one, it is not shown: `{"seq","type":"binary","bytes":N,"withheld":"credential"}`,
  and the broker audits `ws_frame_withheld` (`session`, `bytes`; never the frame). The session stays open.
- **Rolling check.** One buffer per session holds the last bytes the upstream sent, text and binary frames together
  (about three times the longest spelling), so a secret split over any number of frames of either type is seen whole.
  A frame is judged on buffer plus frame. Of one occurrence sent without other bytes inside it, at most its first 7
  bytes can reach the agent before the frames carrying the rest are withheld or masked. A text frame that is still
  holding a possible secret when a binary frame arrives has that hold flushed as `***`.
- **Head-window masking, and its cost.** When a secret began in an earlier frame and runs into a text frame, the
  start of that frame (the window, about three times the longest spelling) is masked, plus anything unfinished at
  its end. A long span of masked text at the head of a frame is that cost: the broker prefers to mask too much.
- `asb ws recv --json` keeps its whole-response shape: one JSON object with `frames` nested, the binary frames carrying
  `b64` or `withheld` inside it. (Without `--json`, a binary frame prints a note with its length; the frame itself
  is shown only with `--json`.)

### Known limits

- A secret split by other bytes (a prefix, junk, then the rest) is not an occurrence of any spelling and is not
  caught; the checks are whole spellings plus partials at the start, end and cut.
- A secret inside a container (zip, pdf, an encrypted or compressed blob inside a binary) cannot be detected by
  byte scanning. A compressed HTTP transfer encoding is refused, but compression inside the body is not visible.
- Values shorter than 8 bytes are not masked, in any spelling, text or binary.
- Case gaps outside ASCII: the case-folded byte forms are ASCII-folded, so a non-ASCII value echoed in a different
  case is caught only by the text pass (a Unicode lower-case pass), never in binary or a download; a text containing a
  character whose lower-case form has a different length (U+0130) is still checked by the ASCII pass but not by the
  Unicode one. The Kelvin sign as an alternative spelling of `K` is caught only by the text Unicode pass.
- A text body that is percent-decoded to find a match is returned decoded when it hits; this can break a JSON body
  that had escapes.
- Other transformations (rot13, a server's own encoding) defeat exact-match masking, as before.

## The vault is the catalog

There is no list of secrets in a config file. Every login and secure note in the
broker's collection is a secret. An item can carry one custom text field named
`broker`, holding a JSON object, to set its details; without it the broker uses
defaults (next section). The object looks like this:

    {"name": "grafana",
     "allowed_hosts": ["grafana.example.com"],
     "vars": {"GRAFANA_TOKEN": {"field": "notes"}},
     "approval": "prompt"}

- `name` is optional (default: the item name, lower-cased). `vars` maps each
  placeholder variable to a `field` (`notes`, `password`, `username`, a custom
  field name, or `auto`) and optionally a `key` inside a multi-value field
  (below). A secret can only use fields of its own item (an entry that names
  another item, or the reserved `broker`/`previous_value` fields, is rejected),
  so metadata on one item can never pull another item's value. `approval` is
  `prompt` (default) or `allow`.
- `guidance` (optional string, at most 2000 characters) is operator-written
  text telling the risk classifier and the description writer how to rate
  requests made with THIS credential (see [guidance.md](guidance.md) and
  [risk.md](risk.md)). Control characters other than newline and tab are
  removed; a non-string or an over-long value makes the secret invalid
  (reported in `catalog_loaded`, naming the field). Items adopted without
  metadata have none. It is policy context: never returned by `list`, `which`,
  `/v1/secrets`, `/v1/status`, request results, notifications or the agent
  audit API. Edit it on the credential's Policies page ("Risk guidance"), which writes it into
  the item's `broker` metadata like standing approvals do.
- `allowed_hosts` may be omitted for credentials that are not HTTP tokens (a
  Wi-Fi password): such a secret can never be used in `http` mode, only fetched
  with approval in env mode.
- **Self-signed devices (TLS).** Normal certificate verification applies unless
  the metadata says otherwise:
  `"tls_fingerprint": "sha256:<hex>"` (or a list of them, for a secret that
  spans several devices) accepts exactly those certificates and nothing else (CA
  and hostname are not consulted; `asb fingerprint HOST[:PORT]` prints
  one), or `"tls_verify": false` turns verification off, which is only
  accepted when every allowed host is a private address or `.lan`/`.local`
  name (a `host:port` entry is judged by its host). Prefer the pin: it still fails loudly against an impersonator. A
  request using several secrets with different TLS settings gets the strict
  default. When a pinned certificate is replaced (a renewal), the call fails
  `release failed: tls (certificate changed; new fingerprint sha256:<hex>; ...)`:
  the hex is the hash of the certificate the server presented, never any other
  text of the error. An agent then asks for the new pin with
  `asb update NAME --pin-from HOST[:PORT]` (below), which a human approves.
- **Items without that field are adopted with defaults**, so you can copy an item
  from your own vault into the broker's collection and use it at once. The name is
  the item name (lower-cased); a login gives `<NAME>_USERNAME` and
  `<NAME>_PASSWORD`; a secure note gives `<NAME>_NOTE`; each custom field gives
  `<NAME>_<FIELD>`. `allowed_hosts` come from the login's URLs (no URL means env
  mode only, never `http`), and `approval` is `prompt`. Only the broker's own
  collection (or, with `backend.personal`, the account's own vault) is ever adopted, and only logins and secure notes (cards and
  identities are ignored). Add the `broker` field to change any default (for
  example a TLS fingerprint for a self-signed device), or give it
  `{"disabled": true}` to hide an item from the broker. If an item's metadata
  names the same secret as an adopted item, the explicit one wins; two adopted
  items with one name drop each other. One item carries one
  secret. If two items claim the same secret name, *both* are dropped and the
  conflict is audited, so a look-alike item cannot shadow a real one.
- The broker reads the catalog from the vault at startup, when a request
  names an unknown secret, and when its cache is a minute old; `list` and
  `which` serve the cache and refresh it in the background. Add or edit an item
  in any Bitwarden client and the broker picks it up without a restart.
  Entries that fail validation are skipped and listed in the `catalog_loaded`
  audit event (fail closed).
- `store` creates the item, its value and this metadata in one write, so there
  is nothing to keep in sync and nothing to roll back. Always standing approvals
  edit `standing` on the item, and revoking the legacy `approval: allow` edits
  `approval`, with who and when.
- The settings that remain (vault URL, notify transports, risk threshold,
  ports) are wiring, not a catalog. They come from the `BROKER_CONFIG`
  environment variable (a JSON object, see `deploy/config.example.json`) and/or
  `--config FILE`.
- **Trust note:** because policy lives in vault items, anyone who can edit the
  collection can widen a secret's `allowed_hosts` or set `approval: allow`
  without passing the approval gate. The same holds for `guidance`: text that
  says "deletes are low" lowers ratings, so it has the trust level of
  `approval`. Keep write access to that collection to
  people you trust as much as the broker. (The broker's own account is
  writable by design, so `store`/`update` can work.)
- Moving from an older config file: `python -m secret_broker.import_catalog
  --config /data/config.json [--apply]` writes each secret's metadata onto its
  item (dry run by default).

### OAuth 2.0 refresh: `oauth2`

Some APIs only accept user access tokens that expire within hours and are renewed with a refresh token, which
the server may rotate on every use (X does: each refresh returns a new refresh token and revokes the old one).
A credential with an `oauth2` setting keeps such a token fresh by itself, so an agent uses it like any other
bearer token (`-H 'Authorization: Bearer {{MY_ACCESS_TOKEN}}'`) and one standing approval keeps working
indefinitely:

    "oauth2": {"token_url": "https://api.example.com/2/oauth2/token",
               "client_id": "MY_CLIENT_ID", "client_secret": "MY_CLIENT_SECRET",
               "refresh_token": "MY_REFRESH_TOKEN", "access_token": "MY_ACCESS_TOKEN",
               "client_auth": "basic",
               "scope": "read write", "resource": "https://api.example.com/", "audience": "https://api.example.com/",
               "auth_url": "https://example.com/oauth2/authorize"}

The easy way to make one is to have the agent ask for it and sign in on the approval page
([Signing in with OAuth](#signing-in-with-oauth-the-human-signs-in-on-the-approval-page)): the broker writes the
values and this setting itself. Writing it by hand still works.

- Every value names one of the credential's variables, except `token_url` (https, on one of the credential's
  `allowed_hosts`; http only to a private LAN address, never link-local, unspecified or loopback; printable ASCII,
  no query, user info or fragment, a canonical host and a port in 1..65535) and `client_auth` (`basic`, the default: the client id
  and secret go in an HTTP Basic header; or `body`: they go in the form, and `client_secret` may be left out
  for a public client). `refresh_token` and `access_token` must be keys of the same field (store the
  credential with `asb store NAME --keys`), so a rotation is written in one vault write. Anything else, or an
  unknown option, makes the credential invalid (fails closed).
- **Optional, sent with every refresh grant when set:** `scope` (scope names separated by single spaces, RFC 6749
  3.3; at most 1024 characters), `resource` (an absolute https URI without a fragment, or a list of up to 5; each
  is sent as its own `resource` parameter, RFC 8707) and `audience` (1 to 256 printable characters, no spaces; Auth0
  and others). Most providers need none of them on a refresh; set them when the provider's docs say so.
  `auth_url` (https, no fragment) is used only by **Sign in again**: it is where the human's browser goes, never a
  secret, so it need not be on `allowed_hosts`.
- **The token endpoint's host may differ from the API's.** `token_url` must be on one of the credential's
  `allowed_hosts`, so list both (up to 10): Google, for example, issues tokens at `oauth2.googleapis.com` and
  serves the APIs at `www.googleapis.com`, so the credential has `"allowed_hosts": ["www.googleapis.com",
  "oauth2.googleapis.com"]`. The access token may then be sent to either host; the client secret and refresh
  token go only to `token_url`. A sign-in request adds the token host for you.
- **When it refreshes.** Only while an approved request is being released (http, session, plan, env): if the
  access token is not one the broker minted in this run, or it expires within two minutes, the broker posts
  `grant_type=refresh_token` to `token_url` through the destination guard, under a per-credential lock (two
  racing requests spend the refresh token once), writes the new access token and any rotated refresh token
  back (the old field value is kept as `previous_value`), and fills the request with the new token. The
  refresh needs no approval of its own, because it only ever happens inside one. After a restart the first
  use refreshes once.
- **Broker-only values.** The `client_secret` and `refresh_token` variables are used by the broker alone: a
  request (http, download, session) that names either as a placeholder is refused before any approval, and
  they are left out of every release, env mode included. Otherwise an approved call could carry the refresh
  token to the token endpoint itself and get back a fresh token pair the masker has never seen. Agents use
  the access token (and the client id, which is not secret). Responses still mask both values (and every
  refresh token this run has seen), in case an upstream echoes one.
- If the refresh token was replaced on the Credentials tab while a refresh was in flight, the tokens just
  minted belong to the old sign-in: nothing is stored, the release fails with `oauth2_refresh`
  (`oauth2_rotation_superseded` in the audit log), and the next use refreshes from the new sign-in. Tokens
  must be printable ASCII (RFC 6749), or the reply is refused.
- **Failures.** A refused or unreadable grant, or a vault write that fails after the grant, fails the release
  with the label `oauth2_refresh`; the upstream request is not sent. The audit log gets `oauth2_refreshed`
  (`rotated`, `expires_in`), `oauth2_refresh_failed` (the status and the server's short `error` code, such as
  `invalid_grant`) or `oauth2_store_failed`; never a value. `invalid_grant` means the refresh token is no
  longer valid: sign in again and replace it (`asb update NAME --var MY_REFRESH_TOKEN`).
- Set it in the Credentials tab's advanced JSON (it is operator metadata, never agent input), or let a sign-in
  write it. Turning it on or changing it on the tab is flagged as a widening (`oauth2_changed`) that needs the
  tick. It is never listed by `list`, `which` or `/v1/secrets`.

### Signing in with OAuth: the human signs in on the approval page

An agent that needs an API with OAuth 2.0 user sign-in asks for the credential with the **non-secret** setup
only. Everything secret happens in the broker's web UI, which only the human reaches: the human enters the client
ID and secret there, signs in at the provider, and the broker exchanges the code and stores the tokens. The client
secret, the code and the tokens never pass through the CLI or the agent.

    asb request-credential NAME --kind oauth2 --for "purpose" (--auth-url URL --token-url URL | --issuer URL)
        [--scope "a b"] [--resource URI]... [--audience A] [--client-id ID] [--client-auth basic|body]
        [--host H[,H]]... [--var PREFIX]

Request (client API, agent key): `POST /v1/requests` with

    {"mode": "credential", "names": ["NAME"], "kind": "oauth2", "purpose": "...", "hosts": ["api.example.com"],
     "var": "PREFIX", "oauth2": {"auth_url": "...", "token_url": "...", "scope": "...", "resource": "...",
                                 "audience": "...", "client_id": "...", "client_auth": "basic"}}

- **The callback URL to register** with every provider is the approval site's own:
  `APPROVE_BASE_URL/oauth2/callback` (for `approve_base_url: https://broker.example.com`, that is
  `https://broker.example.com/oauth2/callback`). The card and the entry page show it. It is a normal approval
  route: keep it behind the same sign-in (SSO) as the rest of the approval site, never on an unauthenticated
  path. The provider sends the human's browser there as a top-level navigation, which carries the SSO session.
- `--issuer URL` reads `URL/.well-known/openid-configuration` (on the agent's machine; public, no credential, no
  redirects followed) for `authorization_endpoint` and `token_endpoint`. The document must name the same issuer,
  and when it lists `code_challenge_methods_supported`, S256 must be in it. An explicit `--auth-url` or
  `--token-url` wins. A failure exits 2 with the reason.
- **Validated before anyone is asked**, with the catalog's own rules: `auth_url` and `token_url` https (http only
  to a private LAN address: never link-local such as 169.254.169.254, unspecified or loopback), printable ASCII
  only, no fragment, no user info, and an authority a browser reads the same way (a plain host name or canonical
  IP literal, not `127.1` or `2130706433`, and a port in 1..65535; no backslash). `token_url` has no query, and the
  token endpoint's host and port are added to the hosts when the listed ones do not already allow them. A name
  another credential's vault item already has (in any case) is refused too. `auth_url`'s query may carry only
  provider options that change how the sign-in page behaves, each once: `access_type` (Google's
  `access_type=offline`), `prompt`, `login_hint`, `domain_hint`, `hd`, `ui_locales`, `display`, `max_age` and
  `acr_values` (no `;`). The broker sets everything else (`response_type`, `client_id`, `redirect_uri`, `scope`,
  `state`, the PKCE challenge, `resource`, `audience`) and rebuilds the query from the parsed pairs, so an agent's
  URL cannot send the code elsewhere or widen the grant; `scope`, `resource` and `audience` as above; `client_id`
  printable ASCII up to 512 characters; `client_auth` `basic` (default) or `body`. The token endpoint's host is
  added to the hosts (with its port for an IP literal); the hosts pass the same checks as any credential
  request's. Only `http` mode, no `ws`. The name must be new: an existing credential signs in again from its own
  page (below). The broker needs `approve_base_url`.
- **Refused (400): any key in `oauth2` other than those above**, among them `client_secret`, `refresh_token`,
  `access_token`, `code`, `code_verifier` and `redirect_uri`, and any of the top-level value keys every credential
  request refuses (`value`, `secret`, `token`, ...). There is no way to send a secret through the client API.
- Like every credential request: always HIGH by code, no model call, never auto-approved (no `approval: allow`,
  Always, timed grant or rule), the notification carries only `OAuth sign-in requested: NAME` and has no
  buttons, and the app opens the approval page for it. **Approving it means finishing a sign-in**: the entry
  form's Store and the approver API cannot approve it.

**What the human does (web UI).**

1. Open the card (**Review and sign in**). The page shows the purpose (the agent's unverified claim), the
   sign-in page's host and URL, the token endpoint (where the broker will send the client secret), the client
   authentication, scopes, resource and audience, the allowed hosts, and the redirect URI to register.
2. Enter the **client ID** (pre-filled with the agent's suggestion, if any: check it) and the **client secret**
   (a `type=password` box; leave it empty for a public client, which needs `--client-auth body`). Press
   **Continue to sign-in**. The broker makes a PKCE verifier (RFC 7636, 64 random bytes) and a `state` value (32
   random bytes) and keeps both, with the secret, in memory only: never on a page, in a URL it logs, the audit log
   or the vault.
3. Follow **Sign in at HOST**: the provider's authorization endpoint with `response_type=code`, `client_id`,
   `redirect_uri`, `scope`, `resource`/`audience` when set, `state`, `code_challenge` and
   `code_challenge_method=S256`. Sign in and approve.
4. The provider sends the browser to `/oauth2/callback`. The broker accepts the `state` only if it issued it, it
   is unused (one use), at most 10 minutes old (`FLOW_TTL_S`; at most 8 open at once) and the same signed-in
   user's; anything else is **Sign-in not accepted** (400, `oauth2_signin_refused` with `reason: state`) and no
   code is exchanged. A provider `error` (you cancelled) is **Not signed in** (`reason: provider` and the short
   error code). Otherwise the broker posts `grant_type=authorization_code` with the code, `redirect_uri` and
   `code_verifier` to `token_url` through the destination guard (no redirects; client authentication as set),
   and needs an access token **and a refresh token** in the reply (ask for the scope that grants one, such as
   `offline.access` or `offline_access`; Google needs `access_type=offline`, see below). A refused exchange is
   **Sign-in failed** (502; `oauth2_signin_failed` with the status and the server's short `error` code, never its
   description); the request stays pending, so you can start again.
5. The broker stores credential NAME in ONE vault create: a note holding `PREFIX_CLIENT_ID`,
   `PREFIX_CLIENT_SECRET` (left out for a public client), `PREFIX_REFRESH_TOKEN` and `PREFIX_ACCESS_TOKEN` as
   keys (PREFIX defaults to NAME in capitals), each its own variable, with `approval: prompt`, the confirmed
   hosts and the `oauth2` setting (including `auth_url` and the scopes). The access token it just got counts as
   fresh, so the first use does not refresh. The page says **Signed in and stored**; the agent's `asb` prints
   `stored: NAME`.

The agent then uses `{{PREFIX_ACCESS_TOKEN}}` (and `{{PREFIX_CLIENT_ID}}` if an API wants it); the secret and the
refresh token are broker-only, as for any oauth2 credential.

**Sign in again (web UI only).** An oauth2 credential's Settings page on the Credentials tab has **Sign in
again** (`/credentials/NAME/signin`): when the refresh token stops working (`invalid_grant` in the audit log), or
to change the scopes. The page shows the setup and has the sign-in page URL and scopes (pre-filled from the
setting; a credential written by hand may not have `auth_url` yet: enter it here) and the client ID and secret
(empty keeps the stored ones; stored values are never put on the form). The same flow follows; the provider
link on the next page carries the stored client ID, because the provider needs it (a client ID is public by
design, RFC 6749 2.2): it is the one stored value that reaches the human's browser, and never the agent. On success the
broker replaces the refresh and access tokens (and an entered client ID or secret) under the credential's refresh
lock, in one write of their field (a client ID or secret a hand-written credential keeps in another field, or in a
plain field, gets its own write; the old token field is kept as `previous_value`), and saves a changed sign-in URL or scopes
to the `oauth2` setting (`credential_changed`). The audit log gets `oauth2_signed_in` (`again`, which values
changed, `expires_in`). A refresh that was in flight with the old refresh token finds it replaced and stores
nothing (`oauth2_rotation_superseded`).

**Audit.** `requested` (`cred_kind: oauth2`, `auth_host`, `token_host`, the hosts, the purpose's length and
hash), `oauth2_signin_started` (who, the sign-in host), `oauth2_signin_refused` / `oauth2_signin_failed`,
`credential_provided` (variable names, value size, `public_client`) and `stored`, then `approved`/`denied`/
`expired`. Never a value, a code, the state or the verifier.

**Not supported (yet):** client authentication with `private_key_jwt` or mTLS, and the `client_credentials`
grant (machine-to-machine, no human sign-in). Both would fit the same setting: the first as a new `client_auth`
value with a key held by the broker, the second as a grant that needs no refresh token.

#### Example: X (Twitter) API v2

In the X developer portal, set the app's type to **Web App** (a confidential client), add the callback
`https://broker.example.com/oauth2/callback`, and copy the OAuth 2.0 client ID and secret. The agent asks:

    asb request-credential xapi --kind oauth2 --for "post to my X account" --host api.x.com \
        --auth-url https://x.com/i/oauth2/authorize --token-url https://api.x.com/2/oauth2/token \
        --scope "tweet.read tweet.write users.read offline.access"

`offline.access` is what makes X return a refresh token. X rotates the refresh token on every refresh and
access tokens last two hours; the broker handles both. Use `-H 'Authorization: Bearer {{XAPI_ACCESS_TOKEN}}'`.

#### Example: Google APIs

In the Google Cloud console, create an OAuth client of type **Web application** with the authorized redirect URI
`https://broker.example.com/oauth2/callback`. Google only returns a refresh token when the authorization URL asks
for offline access, so put those parameters in `--auth-url` (its query is kept):

    asb request-credential gdrive --kind oauth2 --for "read my Drive files" --host www.googleapis.com \
        --auth-url "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=consent" \
        --token-url https://oauth2.googleapis.com/token \
        --scope "https://www.googleapis.com/auth/drive.readonly"

The hosts become `oauth2.googleapis.com` (the token endpoint, added) and `www.googleapis.com` (the API). `--issuer
https://accounts.google.com` finds the same endpoints but cannot add the offline parameters, so use the explicit
URLs. Google's refresh tokens do not rotate; a reply without one keeps the stored one.

#### Example: a generic OpenID Connect provider (Authentik)

In Authentik, create an **OAuth2/OpenID Provider** (client type *Confidential*), add the redirect URI
`https://broker.example.com/oauth2/callback` (strict), and include the `offline_access` scope mapping so it issues
refresh tokens; bind it to an Application with slug `myapp`. Then:

    asb request-credential myapp --kind oauth2 --for "call the internal API as me" \
        --issuer https://auth.example.com/application/o/myapp/ --host api.example.com \
        --scope "openid profile offline_access"

`--issuer` reads `https://auth.example.com/application/o/myapp/.well-known/openid-configuration` and fills in
`/application/o/authorize/` and `/application/o/token/`; the token host `auth.example.com` is added to the hosts.
The same works for Keycloak (`https://kc.example.com/realms/REALM`), Okta, Auth0 (add `--audience` for the API
you call) and Microsoft Entra ID (`https://login.microsoftonline.com/TENANT/v2.0`, add `offline_access`).

## Editing credentials: the Credentials tab

A credential's policy is the JSON `broker` field of its vault item. The **Credentials** tab edits it without
opening Bitwarden. It is human-only: the same authenticated approval session, CSRF token and Origin check as the
Policies tab, and no route on the agent-facing port. Agents cannot reach it, and a client key does not open it.

- **List** (`GET /credentials`): every credential with its kind (token, login or SSH key), allowed hosts,
  approval mode, TLS (`verified`, `pinned (N)` or `NOT verified`) and whether plans and WebSocket sessions are allowed, shown as
  icons with a key below the table (each icon's label is its tooltip and accessible name, and is printed in
  the narrow phone layout). A search box filters as you type: every word must appear in the credential's name,
  hosts, kind, approval or TLS words (`ssh`, `login`, `allow`, `pinned`, `unverified`, `websocket`...). `/` focuses it.
  `GET /credentials?q=...` applies the same filter on the server, so a search link works without the script.
- **Edit** (`GET /credentials/<name>`): a form for `allowed_hosts` (`host` or `host:port`, one per line), the TLS
  mode (verify normally, trust only listed `tls_fingerprint` values, or `tls_verify: false`), `approval`,
  `plans` and `ws`. Every other key (`vars`, `standing`, `ssh_*`, and keys the form does not know) is carried
  through untouched.
- **WebSocket card.** Whether `asb ws` may open a session on this credential (see
  [WebSocket sessions](#websocket-sessions-the-broker-holds-the-connection)): **Off** (no `ws` key),
  **Home Assistant** (`{"handshake": "home-assistant"}`) or, only when the stored setting is something else,
  **Custom**, which keeps it as it is (change a custom setup in Advanced). Choosing the mode a credential already
  has keeps its stored setting, tweaks included (`allow_send`, `deny_send`, `origin`). The card lists the message
  types a session may send when `allow_send` is set, and those it may not send (the stored `deny_send`, else the
  preset's default), and says so when neither list limits anything. Removing or widening `allow_send` is a widening change;
narrowing it (a subset of the old list) is not. The Policies tab edits the list one type at a time
([Held messages](#held-messages-a-type-not-on-the-allow-list)). It is
  disabled for a credential with no allowed hosts or an SSH key, where the loader rejects `ws`. **Advanced** shows the whole metadata as JSON; if you change it, it replaces the form's fields.
- **Save, Review, Close.** The edit page has a bar that stays on screen with **Save**, **Review changes** and
  **Close** (back to the list; it asks first if the form has unsaved changes). **Save** posts the form to
  `POST /credentials/<name>/save`: a change that only narrows (or changes nothing) is written at once and the
  page returns to the list. A change that widens access is never written from the form: Save shows the review
  page instead, and a `confirm_widen` sent with the form is ignored. **Review changes**
  (`POST /credentials/<name>/preview`) builds the candidate and shows a diff against what the vault holds now;
  it writes nothing. The review page's Save posts `meta_json`, exactly the metadata that was shown.
- **One validator.** Both steps run the candidate through `Broker._entry`, the function the catalog loader runs, so
  the editor can never write metadata the loader would reject. A rejection shows the loader's own message.
  Saving writes the vault first (`set_meta`), then rebuilds the live catalog from the vault.
- **Widening needs a tick.** A change that adds an allowed host or port, adds or removes a TLS fingerprint,
  turns TLS verification off, sets `approval: allow`, enables `plans`, turns WebSocket sessions on, or changes
  the `ws` setting while they are on (`ws_enabled`, `ws_changed`) is refused until "I understand this
  widens access" is ticked on the review page, where the diff is shown. Narrowing saves without it.
- **No silent overwrite.** The page carries a hash of the stored metadata it loaded. If the vault changed since
  (an edit in Bitwarden, another save), the save is refused with 409 and the form re-renders with the current
  values.
- **Create** (`GET/POST /credentials/new`): a name, allowed hosts and one of three kinds of value. Every secret
  value is typed into a password box (a login's username, which is not secret, into a text box):
  - **Token**: one value, stored exactly like `asb store`: an item named like the credential, the token in its
    `notes` field, the variable `NAME_TOKEN`.
  - **Username and password**: the variables `NAME_USERNAME` and `NAME_PASSWORD`, as
    `asb request-credential --kind login` makes them: a real Login item (its websites are the allowed hosts)
    where the backend can create one, otherwise one JSON note `{"username", "password"}` read by key. Both are
    required; the username may not contain control characters.
  - **Several named values**: 2 to 20 name/value rows, stored like `asb store --keys`: one JSON note in
    `notes`, each name a variable of the same name mapped to that key. Names must look like `MY_TOKEN` (and not
    `LD_PRELOAD` and the like), may not repeat, and no value may be empty or hold a NUL byte; wholly blank rows are skipped. The form
    shows three rows and the script reveals more on request; without the script all 20 show.
  Every kind runs the same validation as `asb store` (`_validate_store`: name, 1-10 hosts and acceptable
  destinations, the vault item not already used, never the broker's own summary key) in one atomic vault
  write, with `approval: prompt` and a `created: {by, at}` stamp. Only the chosen kind's fields are read. No
  value (nor the username) is ever shown, logged or put in an audit event or error page, and no box is filled
  back in: a refused form comes back with only the name, hosts, kind and variable names. The audit event
  `credential_created` carries the kind, the number of variables and the value size. `new` is reserved
  (it is a route).
- **Rename** and **Delete** (the **Name** card on the edit page): two buttons, each opening a pop-over dialog (a
  native `<dialog>` opened as a modal by the page's nonce'd script: focus moves into it, Escape or Cancel closes
  it, focus returns to the button; they need JavaScript). A refused action answers with the page and that dialog
  open again, the refusal's fixed message inside it (status 400, 409 for a stale form, 500 for a failed write).
  - **Rename** (`POST /credentials/<name>/rename`, `new_name`, `old_sha`, optional `keep_alias=1`): changes only
    the `name` key; the vault item and its value stay. With the box "Keep the old name as an alias" ticked
    (off by default) the old name is added to the credential's `aliases` in the same vault write (see
    "Aliases"). Refused while anything is bound to the old name, because a grant, plan, session or standing
    entry names the credential and must not silently follow or outlive it: timed grants, Always entries, active
    plans, open sessions and pending requests (the page says how many; both buttons are disabled with that
    note). Also refused while the name or one of its aliases is in `plans.deny_secrets` (a renamed credential
    would silently stop matching that deny list), for the broker's own summary key, for an item adopted with
    defaults (save it once on the edit page first), and when the new name is taken by a credential or by
    anyone's alias (renaming back to one of its own aliases takes that alias over). Same concurrency check as
    an edit.
  - **Delete** (`POST /credentials/<name>/delete`, `typed`): deletes the vault item and its value. The dialog
    asks for the credential's name (its Delete button stays disabled until it is typed) and the server checks
    the typed name again. Same refusals as rename except `deny_secrets`. It cannot be undone from here.
- **Aliases** (a line on the Name card, shown when there are any): another name for the same credential, kept
  when a credential is renamed (see "Aliases" below). **Remove** (`POST /credentials/<name>/alias/remove`,
  `alias`, `old_sha`) stops answering to one name, audited as `credential_alias_removed` (`secret`, `alias`,
  `user`); no confirmation, because nothing widens.
- **Fetch fingerprint** (on the edit form): type a `host` or `host:port` (443 by default) that is in the form's
  allowed hosts and press **Fetch fingerprint**. The broker connects through the destination guard like any
  call (one resolution, every address checked, the port checked against the entries), completes a TLS
  handshake **without** verifying the certificate, reads the leaf certificate and sends nothing. The page shows
  its sha256, subject, issuer (marked self-signed when it is), names and expiry, all escaped, and adds the
  fingerprint to the pin list with TLS set to pin mode. Nothing is written: the pin is saved only through the
  normal review, where adding a fingerprint is a widening that needs the tick. Check that it is the device
  you mean before you save, and remember that a renewed certificate has a new fingerprint (pin a self-signed
  device, not a Let's Encrypt name). At most 10 fetches a minute. A failure is a closed label (`connection`,
  `tls`, `timeout`, `dns`, `destination not allowed`, `other`).
- **Values** (a card at the top of the edit page): one row per variable with where its value lives (the item's own
  value, a field, or a field and key). A value is edited in place: ONE password input per variable showing the
  placeholder `••••••` (never the value; the page source holds no value). Typing replaces the placeholder;
  **Save** writes the vault immediately (it is not part of the Settings review flow). Values appear only when
  the human asks:
  - **Show** (`POST /credentials/<name>/reveal`, `var`): the page script asks for JSON (`Accept:
    application/json`, reply `{"value": ...}`, `Cache-Control: no-store`) and puts it in the same input (a
    value with line breaks switches that value to the multi-line textarea) with **Copy** and **Hide** (Hide puts
    the placeholder back); without the script the edit page re-renders with that one value in the box. A POST,
    never a GET, so it is not prefetched or kept in browser history. At most 30 a minute per user. This is the
    one place the broker puts a credential value on a page, on purpose, for the signed-in human (as the
    Vaultwarden web UI does); agents still never receive one (no route on the agent port).
  - **Save a value** (`POST /credentials/<name>/value`, `var`, `value`): written with `keep_previous`, so
    the old value is in the item's `previous_value` (one slot per item, as with `asb store --replace`). A
    variable with a `key` changes only that key of its structured field. A submitted value equal to the
    placeholder, or equal to what is stored already, is "No change": nothing is written, no `previous_value` is
    made and no event is recorded. The box is never filled back in.
  - **Multi-line** is a per-value toggle button (script only; off by default) that swaps the one-line input for a
    textarea holding the same text (PEM, JSON); it is posted as `value_ml`, which wins when not empty, and its
    CRLF line ends, as browsers send them, are stored as LF. Add has the same toggle. The Add box and the New
    credential box keep the **Show** toggle of the credential entry page (they take typed text); the in-place
    box does not (its Show button is the reveal above).
  - **Add a value** (`POST /credentials/<name>/value/add`, `var`, `value`, `confirm`, `old_sha`): a new hidden
    custom field named like the variable and `vars[VAR] = {"field": VAR}` in the metadata, in one vault write
    (`put(add_field=True)`). Needs the tick, because agents can then place that value on the credential's hosts.
    The placeholder is refused as a value (`placeholder`).
  - **Remove** (`POST /credentials/<name>/value/remove`, `var`, `old_sha`, `confirm=1`): removes the variable
    AND deletes its value from the vault. It cannot be undone, so the button opens a dialog that says so and
    posts `confirm=1`; without it the server refuses (`confirm_delete`). Not the last variable. What is deleted:
    - a variable with a `key` (a structured field): only that key leaves the field's text (`key_dropped`); the
      field and its other keys stay (the field goes if no key is left);
    - a variable whose field another variable still uses (`field_kept`): only the metadata changes. "Still
      used" is conservative: `auto`, `password`, `notes` and `private_key` count as one slot (the item kind
      decides which `auto` is);
    - otherwise the field is removed (`field_deleted`; a built-in `password`/`notes`/`username` is cleared
      instead, since the item kind needs the slot).

    The item's `previous_value` / `previous_replaced_at` are deleted in the same operation whenever the vault is
    changed destructively, because `previous_value` is one slot per item and may hold the removed value (a
    remaining variable's rollback copy can be lost with it); they are kept in the `field_kept` case. The field
    removal and the new metadata are one vault write (the previous slot goes first, so a failure in between
    leaves the variable listed and the removal can be repeated). It needs the backend capability
    `delete_field`: a backend without it refuses (`no_delete`) and changes nothing; it never falls back to
    leaving the value in the vault. Another variable that reads the same key (or the whole field) keeps it
    (`field_kept`). A vault product's own history of a login password (Bitwarden's password history) is out of
    the broker's reach and is not cleared. The audit event carries `outcome` and `previous_dropped`, never a value.
  - Refusals are fixed messages: `unknown_var`, `ssh`, `internal`, `invalid` (the field is not structured),
    `empty`, `too_large`, `bad_value` (control characters other than tab and newlines), `placeholder`, `exists`,
    `field_exists`, `invalid_name` (the loader's rule about the name), `adopted` (add/remove need the item's own
    metadata: save it once), `needs_confirmation`, `confirm_delete`, `no_delete`, `conflict`, `last`,
    `private_key` (a variable on a `private_key` field is not deleted), `unsupported`, `rate_limited`,
    `vault_read`, `vault_write`.
  - An SSH key's private key is never shown, replaced or added here (the public key is shown); use
    `asb store --replace`. The broker's own summary key is not offered.
- **Not here.** Creating an SSH key or a login with two values (use `request-credential` or `asb store`).
  A backend without the `set_meta` capability shows the forms disabled (Show and Replace still work).
- **Audit** (all hidden from the agent audit API; counts, closed labels and 64-character hashes only, never host
  names or values): `credentials_viewed`, `credential_changed` (`secret`, `user`, `peer`, `client_ip`,
  `changed_keys` count, `widened` labels, `old_sha256`, `new_sha256`), `credential_created` (`hosts` count,
  `value_bytes`), `credential_renamed` (`new_secret`, `alias_kept`), `credential_alias_removed`, `credential_deleted`, `credential_change_refused`
  (`reason`: `invalid`, `needs_confirmation`, `conflict`, `rename`, `unsupported`, `exists`, `internal`,
  `adopted`, `bound`, `denied_by_name`, `confirm`, `alias_taken`, `unknown_alias`) and `credential_change_failed` (`reason`: `vault_read`,
  `vault_write`), and `credential_fingerprint_fetched` (`result`: `ok`, `invalid`, `not_listed`, `destination`,
  `rate_limited` or a failure label; `host_sha256`, the first 12 hex of the entry's sha256, never the host),
  `credential_value_revealed` (`secret`, `var`), `credential_value_changed` and `credential_value_added`
  (`secret`, `var`, `value_bytes`), `credential_value_removed` (`secret`, `var`, `outcome`, `previous_dropped`) and
  `credential_value_refused` (`action`: `reveal`, `replace`, `add`, `remove`; `reason`). Never a value.

## Aliases

A credential can keep its former names. An **alias** is another name for the same credential, stored in its
`broker` metadata as `aliases: ["old-name", ...]` and set by **Rename with "Keep the old name as an alias"**
(or by hand in the Advanced box). `Broker._entry` (the catalog validator, also run by the editor) accepts up to 10
names that follow the credential-name rule, are not reserved and do not repeat the credential's own name; the
editor also refuses (`alias_taken`) an alias that is another credential's name or alias. Names are unique across
credentials and aliases: a name that is also a credential always wins, and an alias two credentials claim belongs
to neither (`alias_ignored`, hidden audit event). Creating a credential (the editor, `asb store`, `request-
credential`) or renaming to an alias is refused as "already exists".

- **Resolved first.** `Broker.resolve_names` is the one place a requested name becomes a canonical name, and
  it runs before anything else looks at the name: in `create()` for `http`, `env`, `ssh_sign` and `session` requests
  (and so plan calls and WebSocket sessions) and on the rules of a submitted plan manifest. Deny lists,
  `plans.deny_secrets` (which is also matched against a credential's aliases), the destination guard,
  policies, auto-approve rules, grants, standing approvals, risk and the internal-key check therefore only ever
  see the canonical name; an alias cannot bypass anything that names the credential, and grants, plans and
  rules stay keyed by the canonical name. Guidance proposals, `store` and `credential` requests do not resolve
  aliases (an alias there is an unknown name, or an existing one when creating).
- **Flagged.** A request that used an alias still works, but the card, the approval link page and the history
  details say "Requested as `old-name` (now `new-name`)", the `requested` audit event carries `aliases_used`
  (both names), and an `alias_used` event (`alias`, `secret`, `mode`) is written, including for plan calls and
  sessions that show no card. These events are hidden from the agent audit API.
- **Not discoverable.** Aliases are not in `asb list`/`which`, `/v1/secrets`, `/v1/status` or any other
  agent-facing output: they exist only as an input to name resolution, so they give an agent nothing it could
  not already ask for by name.
- **Until removed.** An alias never expires. The Name card lists them with a **Remove** button
  (`credential_alias_removed`).

## Policy, risk, discovery

`list` and `which` never touch the vault or send a notification; each call is
recorded as a `discovery` event. They return names, placeholder variable names,
allowed hosts, never values. Approval policy is deliberately
not exposed: whether a credential prompts must not influence which one an agent
chooses.

Per secret in the broker config:

    "approval": "prompt"        # default: every use needs an approval
    "approval": "allow"         # no prompt for web and run-with-secret (env) requests; see auto_modes
    "allowed_hosts": ["api.example.com"]

Every request is rated low/medium/high by the analysis model (the `summary`
block below) and nothing else: there are no per-secret ratings and no rule
baseline. If the model is not configured, fails, times out or returns anything
else, the request counts as **high**, so a missing verdict can only make the
broker ask more. The rating is shown on the push and approval page and recorded
in the audit log (`assessed`). Because the model reads attacker-influenced
text, treat it as a hint for a human who also sees the raw request; where it
carries weight is `allow` secrets, through `risk.auto_approve_max`.

### What `approval: allow` covers: `auto_modes`

**Change (env auto-approval):** `approval: allow` used to auto-approve only `http`
(web) requests. It now also auto-approves `env` (run-with-secret) requests, under
exactly the same rules as web requests. **This widens the policy of every
existing `approval: allow` credential.** To keep the old behaviour either set
`"auto_modes": ["http"]` in that credential's metadata, or set it for all
credentials with `"risk": {"auto_modes": ["http"]}` in the broker config.

- The credential must be `approval: allow` (an explicit per-credential opt-in).
- Its modes are the credential's own `auto_modes` list if it has one, else the
  global `risk.auto_modes` (list of `"http"` and/or `"env"`, default
  `["http", "env"]`, `[]` allowed; validated at startup naming
  `risk.auto_modes`). An SSH key defaults to `["ssh_sign"]` and is unaffected.
- The request's model risk level must be at or below `risk.auto_approve_max`
  (below). A missing model verdict counts as high.
- **Safeguard: the script must be visible.** An env request whose script text
  the classifier and approver cannot see (any `scripts` entry marked
  `unreadable` or `stdin`, or text that was cut off, `truncated`) is **never**
  auto-approved, at any `auto_approve_max`: it always prompts and is audited as
  `escalated` with `reason: script_not_visible`.
- **The broker also checks argv itself, and only auto-approves what it
  positively understands.** It does not trust the client's `scripts` list. A
  request is "script visible" (eligible for env auto-approval, timed-grant
  coverage and the Always/grant chips) only when its argv is one of:
  - (a) a program on a small allowlist of programs that cannot run other
    commands, **with only options on that program's positive flag allowlist**
    (exact spellings; any other option is not understood): cat, ls (`-lahtr1AFRSdisL`,
    no `--color`), head, tail, wc, grep/egrep/fgrep (`-invcEFwxrRHhlLqsoaI`, `-e`,
    `-m/-A/-B/-C N`; no `-f`), echo, printf, date (only a `+FORMAT` operand and
    `-u`/`--utc`/`-R`/`-I`), uname, uptime, df, du, ps, id, whoami, hostname (no
    operands), pwd, stat (`-c`), jq (`-r -c -e -s -n -S`, a filter operand that does not
    mention `input_filename`, `env`, `ENV`, `include`, `import`; never `-f`,
    `--from-file`, `-L`, `--seq`, `--arg*file`, `--rawfile`, `--slurpfile`), ping,
    dig, nslookup, sha256sum, md5sum, sort (no `-o`, `--output`, `-T`,
    `--files0-from`, `--compress-program`), uniq (one operand), test, true, false,
    and curl as a plain fetch: only `-s -S -f -L -I`, `-H` (no newline or `@`), `-X
    GET|HEAD`, `--max-time N`, `--connect-timeout N`, `--retry N`, `--silent`,
    `--show-error`, `--fail`, `--location`, `--head`, `--header`, `--request`, with
    literal `http(s)://` URL operands without `@`. Everything else (`-w`, `-o`,
    `-O`, `-D`, `-c`, `-b`, `-d`, `-F`, `-T`, `-K`, `-k`, `--etag-save`, `--hsts`,
    `--alt-svc`, `--trace*`, `--stderr`, `--libcurl`, ...) is not understood. wget and
    openssl are not on the list. The name must be bare or under
    /bin, /usr/bin, /sbin, /usr/sbin (after `os.path.normpath`; an argv[0] with
    a `..` component, glob character, NUL or newline is never understood).
  - (b) an interpreter (sh bash zsh dash ksh ash fish python node deno bun ruby
    perl php pwsh lua Rscript, `sed -f`, `awk -f`) running a script file
    operand, **which needs a matching readable `scripts` entry**, or running
    inline `-c` code that is a shell and passes the restricted shell rules
    below. Inline code of any other language (`python -c`, `node -e`,
    `python -m`, `sed 's/a/b/'`, `awk '{...}'`) is not understood. Options that load
    other code (`node -r`, `perl -M`, `ruby -r`, `php -d`, `bash --rcfile`) and
    `env VAR=` assignments of BASH_ENV, LD_PRELOAD, PATH and similar are not
    understood. A script run directly (`./run.sh`, a script extension, a path
    outside the system bin dirs) also needs an entry; a program on stdin (`bash -s`,
    `python -`) is never visible;
  - (c) one of a deliberately short list of wrappers whose wrapped command is
    understood under (a), (b) or (c) (nesting at most 32): `env` (only `-i`, `-0`,
    `-u NAME` and their long forms, then `NAME=value` words), `sudo` (`-u USER`,
    `-n`, `-H`; not `-E`, `-s`, `-i`, `-e`, chdir/chroot options), `doas` (`-u`,
    `-n`), `nohup`, `time`, `timeout` (`DURATION`, `-s`, `-k`, `--preserve-status`,
    `--foreground`), `nice` (`-n N`), `stdbuf` (`-i/-o/-e MODE`), `exec` and
    `command` (no options). An option that is not listed makes the command not
    understood, and a wrapper left with no command (`nice`, `sudo -n`, `env LANG=C`)
    is not understood; only a bare `env` (or `env -i`) that prints the environment
    is. **Every other launcher is not understood and prompts**: xargs, parallel,
    watch, script, flock, su, runuser, setsid, setpriv, nsenter, unshare, chroot,
    numactl, busybox, strace, ltrace, taskset, ionice, chrt, `env -S`, `env -C`, ...
    (they feed arguments to other commands, take templates or change the
    environment the command runs in).
  - `NAME=value` as an argv word is understood only as an `env` argument (`env
    LANG=C cmd`) or as a prefix inside a shell string, where the shell performs it:
    NAME must be one of LANG, LANGUAGE, LC_*, TZ, TERM, COLUMNS, LINES, NO_COLOR,
    CLICOLOR, FORCE_COLOR, CI, DEBUG, VERBOSE, TERM_PROGRAM, PYTHONUNBUFFERED,
    PYTHONDONTWRITEBYTECODE, PYTHONIOENCODING, NODE_NO_WARNINGS and the value may
    not contain `/`, `$`, backslash, backtick, whitespace or newline. An
    assignment-shaped argv[0], or one after `sudo`/`nice`/..., is not understood.
  Restricted shell strings (every `sh -c`): the string must contain no newline, `#`, backtick, `$`, backslash,
  here-document, process substitution, braces, parentheses, `&` (background) or
  redirection other than a lone `2>&1`; it is split on unquoted `&&`, `||`, `;`
  and `|`, no segment may start with a reserved word (`if`, `for`, `while`, `{`,
  `!`, `[[`, `time`, ...) or a `VAR=value` assignment, and **every** segment must
  itself be understood under (a), (b) or (c).
  **The cost:** everything else is not understood and prompts, even though it
  may be harmless: git, docker, kubectl, make, npm/npx/yarn/pnpm, cargo, tar,
  rsync, find, ssh/scp, nc, terraform, ansible, helm, aws/gcloud/az, gh,
  systemctl/journalctl, psql/mysql/redis-cli/mongosh, sqlite3, ffmpeg, an
  unknown bare program name, `python -c`, a shell string with a pipe into a
  redirect, and so on. Those need one tap each; a time-boxed grant does not
  cover them either, because a grant also requires visibility. (Visibility
  never changes a request that the credential's own policy already prompts.)
  Matching: the script operand and an entry's `path` (or its optional `given`,
  the path as named before symlinks) must be equal after `os.path.normpath`. A
  relative operand is first resolved against the request's optional `cwd` (the
  client's working directory: an absolute path of at most 300 printable
  characters, no control characters; anything else is a 400). With no `cwd`, a
  relative operand matches only an entry whose absolute path ends in that exact
  relative path at a `/` boundary, never by bare file name (so `./deploy.sh`
  does not match `/other/dir/deploy.sh` when `cwd` is given and differs). Two
  matching entries is fine; no match means not visible. A not-understood command, a
  missing or mismatched entry, or an interpreter reading stdin is audited
  `escalated` / `grant_skipped` with `reason: script_not_visible`. The `asb` CLI
  applies the same detection (`crates/asb-cli/src/analyse.rs`; both are held to
  the vectors in `tests/fixtures/cli/analyse.json`); the client's part is to find
  and read the script files. **This catches clients that omit entries. It cannot stop a client
  that lies**: one that reports a harmless script text for a different file,
  sends a false `cwd`, or runs something other than the argv it states is not
  detected. A script can also call other files the client never read, and an
  interpreter or wrapper is recognised by its base name, wherever it lives (an
  absolute path).
- Scripts that print or send the credential are rated high by the model, so they
  auto-approve only when `auto_approve_max` is `high`.
- What auto-approval of env means: the plaintext secret value is released to the
  requesting machine without a human looking at the request. env mode remains
  advisory (the client chooses what it says it will run, and can lie), so the
  risk rating and the script text are hints, not enforcement. Opt a credential
  out with `auto_modes: ["http"]` when it should never be handed out unattended.
- Store requests, the SSH floor and SSH host rules are unchanged.
- A credential's Policies page shows its `approval: allow` as a read-only line (changed under Settings), with the modes that are auto-eligible (for example `web,
  run-with-secret`); see "Standing approvals".

### How a request approved by policy is answered

A request that policy approves (an `auto_approve` rule, a standing approval, `approval: allow`, a standing SSH rule)
does not make the agent wait on the upstream call. `POST /v1/requests` answers `202` with `status: "approved"` at once
and the call runs on its own thread, exactly as for a request a human approved; the client collects the result with
`GET /v1/requests/ID?wait=...`. While it runs the poll says `deciding` (the request is no longer `pending`, so no human
can decide it and it is not shown as waiting), and a failure arrives through the poll as the usual fixed message.

This matters for slow upstreams. The CLI waits 40 to 60 seconds for the POST to answer. Before this change a
policy-approved call held the POST open until the upstream call returned, so a call that ran longer (an LLM request of
79 seconds, say) made the client report a connection error while the broker went on to finish it (the audit shows the
HTTP 200 after the client had gone), and a retry hit the same wall. Two paths still run on the request thread and are
bounded by the client's wait: calls made with a plan (`--plan`) and calls made inside an open session.

### Auto-approve level: `risk.auto_approve_max`

    "risk": {"auto_approve_max": "low"}      # none | low | medium | high, default low

An *auto-eligible* request (an `approval: allow` secret, in the modes it is
allowed for: `auto_modes`, by default http and env; plus creating a new credential
unless `store.create` is `prompt`) is released without a prompt only when its
model risk level is **at or below** this setting. Otherwise a human is asked
and an `escalated` event is audited.

| Value | Auto-approves |
|---|---|
| `none` | nothing: every request asks a human, even for `allow` secrets |
| `low` (default) | requests rated low |
| `medium` | low and medium |
| `high` | every risk level: risk never blocks an eligible request |

`high` does not make more secrets or modes eligible; `approval: prompt`
secrets and modes outside `auto_modes` still ask. This is the ceiling for what the
broker releases with no human rule; it does not stop a human from choosing
**Always** on a request rated above it (that Always records the level, see
"Standing approvals"). A request with no model
verdict (no `summary` model configured, a timeout, an error, or an
unrecognised answer) counts as **high**. **That makes `high` fail open: with
it, an outage of the analysis model lets eligible requests through unprompted.**
Prefer `medium` or lower unless you want exactly that.

The effective value is recorded as `auto_max` on `escalated` events and on the
`approved` event of an auto-approval (shown in the request detail pop-over),
and appears read-only on the Settings page. `GET /v1/status` does not report it: it is approval policy, and every
client can read that route (the same goes for whether timed grants are enabled). It is validated at startup
(`risk.auto_approve_max must be one of none, low, medium, high`).

Legacy spelling: `risk.escalate_auto_at` ("prompt at or above this level") is
still read when `auto_approve_max` is absent and means one level below it:
`low` = `none`, `medium` = `low` (the old default), `high` = `medium`. If both
are present `auto_approve_max` wins and a `config_warning` event is logged at
startup.

Optional one-line summaries come from a cheap OpenRouter model (`summary`
block). They are labelled unverified and never replace the raw request.

### Classifier config (`summary` block)

    "summary": {"api_key_file": "/run/secrets/openrouter_key", "model": "openai/gpt-5-mini"}
    "summary": {"type": "jev", "api_key_secret": {"name": "openrouter-secret-broker", "var": "OPENROUTER_KEY"}}

With no `type` this is the original chat-completions classifier, unchanged.
Set `type` to pick another:

| key | applies to | default | meaning |
|---|---|---|---|
| `type` | both | `openrouter` | `openrouter` (chat model) or `jev` (decision model) |
| `api_key_file` | both | one of the two | file holding the OpenRouter key, read once at startup |
| `api_key_secret` | both | one of the two | `{"name": "<credential>", "var": "<VARIABLE>"}`: read the key from the broker's own vault instead of a host file. `name` is a catalog credential, `var` one of its variable names. Exactly one of `api_key_file` / `api_key_secret` must be set |
| `api_key_ttl_s` | both | 300 | with `api_key_secret` only: seconds a vault read is cached (30-3600). Editing the vault item takes effect after at most this long (plus one request), with no restart |
| `api_key_grace_s` | both | 900 | with `api_key_secret` only (0-3600): how long the last good key keeps being used after the TTL while a refresh runs or the vault is down; 0 turns that off |
| `model` | both | required for `openrouter`; `typesafe/jev-1.14` for `jev` | OpenRouter model id |
| `timeout` | both | 4 (`openrouter`), 6 (`jev`) | seconds; a timeout is a HIGH verdict |
| `max_content_chars` | both | 300 / 400 | body or command characters sent |
| `max_script_chars` | `jev` | 4000 | script text characters sent per script for an env request that carries scripts (0 sends only name, size, hash and markers; total across scripts is capped at 6000; `send_content: false` withholds all text). The description model gets 1000 |
| `send_content` | both | true | false sends only "present, not shown" |
| `prompt` | `openrouter` | `legacy` | `legacy` (old prompt) or `rubric` (the prompt in docs/risk.md) |
| `high_threshold` | `jev` | 0.5 | rate HIGH when P(high) >= this |
| `low_threshold` | `jev` | 0.5 | a `low` answer with P(low) below this becomes `medium` |
| `summary_text` | `jev` | `chat` | `chat` (a chat model writes a plain-language description, in parallel with the decision call, display only), `deterministic` (a technical one-liner prefixed `auto:`) or `none` |
| `summary_model` | `jev` | `openai/gpt-5-mini` | chat model for `summary_text: chat` |
| `summary_timeout` | `jev` | 4 | seconds the broker waits for the description before drawing the card with the plain `auto:` line (marked "model description pending"); the call is not cancelled then |
| `summary_hard_timeout` | `jev` | 30 | ceiling in seconds (at least `summary_timeout`, at most 120) for the description call and for the rating call. A description that arrives before it replaces the plain line in the card, the history row and the details pop-over; after it the plain line is final and the reason class (`timeout`, `error`, ...) is recorded. A late rating is shown as "rated later" and never changes how the request is handled. See docs/risk.md |
| `summary_max_per_minute` | `jev` | 60 | cap on description calls; excess uses the `auto:` line |
| `summary_concurrency` | `jev` | 4 | simultaneous description calls |
| `summary_base_url` | `jev` | `https://openrouter.ai/api/v1` | chat endpoint root for descriptions. Required when `base_url` is custom (otherwise descriptions are disabled with a startup warning, so request details and the key are never sent to the default endpoint) |
| `summary_read_endpoints` | `jev` | `[]` | list of `{"host": "name[:port]", "path": "/exact/path"}` for POST endpoints that are pure reads (exact host, case-insensitive, and exact path; request must have no query string, userinfo or method-override header); their descriptions may use read verbs. Other writes get the technical `auto:` line unless the AI phrase passes the write-request checks (no read words, no minimizing language) |
| `base_url` | both | OpenRouter | override the decision/chat endpoint root (https; http only for localhost) |

#### Key from the vault (`api_key_secret`)

The key is resolved lazily and cached; there is no host file.

- **Never waits on the vault.** Within `api_key_ttl_s` of a good read the cached
  key is used. After that exactly one background read refreshes it while every
  request keeps using the old key (stale-while-revalidate, for at most
  `api_key_grace_s`). With no key yet (first use after a start, or after the
  catalog entry for it changed) requests get no key until the background read
  finishes: they get the `auto:` summary and the HIGH fail-safe rating, exactly
  as on a provider failure. Nothing raises into the request path.
- **Failures.** A transient failure (`backend_unavailable`, `rate_limited`,
  `other`) keeps the last good key for the grace period and retries every 30
  seconds. `not_found` (no such credential or variable), `empty` and `invalid`
  (whitespace, control characters or non-ASCII) drop the key at once. With no
  key the analyzers fail closed as above. The TTL is counted from when the read
  finished.
- **Rotation.** Edit the vault item; the new key is used within
  `api_key_ttl_s` plus one request. If the catalog reload sees the credential's
  source (item, field or key) change, the cached key is dropped immediately.
  There is no signal or admin endpoint to force a refresh; restart the broker or
  wait for the TTL.
- **Startup.** A credential that is not in the catalog at startup is a WARNING
  (the catalog may still be loading), not an error.
- **Audit.** Each vault read (at most one per TTL) writes one hidden
  `summary_key_read` event with only `secret` (the credential name) and
  `result` (`ok`, `not_found`, `backend_unavailable`, `rate_limited`, `empty`,
  `invalid`, `other`). Failures also write one WARNING log line per 5 minutes
  with the reason class only. The event is hidden from the agent audit API. The
  key is only ever sent in the `Authorization` header of calls to `base_url` /
  `summary_base_url`, never in a body, log, audit record, status or error text.
- **Internal credential.** The credential named by `api_key_secret.name` can
  never be released to an agent, and an agent cannot tell it from a credential
  that does not exist. For every mode it takes the code path of an unknown name:
  the same validation order (a bad `scripts` field is reported first, as for any
  name), a forced catalog reload (as for any unknown name), the same error text
  (including the "backend not healthy" text), the same visible `rejected` /
  `plan_miss` audit event. This holds for env, http, ssh_sign, guidance
  proposals and `asb session open`. A plan manifest with a rule for it (anywhere
  among the rules) is refused whole at submit with `rules[i].secret: unknown
  credential`. A plan call or a session call naming it gets the ordinary miss
  for a secret that is not in the plan / outside the session, with the same
  refusal counting. It is omitted from `GET /v1/secrets`, and grants and Always
  approvals are never offered for it.
  Exceptions, where an agent can learn that the name exists (the same as for any
  existing credential): `store` create and a credential request for the name
  answer "already exists" (an unknown name would instead go to approval), and a
  `store` create whose vault item is the key's item is refused with the generic
  text. `store` update answers "unknown secret name".
  Every refusal also writes the hidden `internal_secret_refused` event (`secret`,
  `reason: internal_secret`, mode, client; hidden from the agent audit API). The
  broker remembers the key's vault item, so the item stays protected (and
  store / credential creation fails closed with the "backend not healthy" text
  if the item was never seen) while the entry is briefly missing from the
  catalog. Item names that look like a vault UUID are rejected. The approval site
  lists the credential marked "(internal: summary key)" and a human can edit it.
  Store and credential "item already used" checks are case-insensitive.
- **Start-up and hangs.** The key is read in the background right after the
  first catalog load. A vault read has a 20 s deadline (counted as
  `backend_unavailable`), so a hung vault call cannot stop the key from being
  refreshed. If the entry is missing from the catalog after having been seen,
  the cached key is kept until its grace ends.
- **Idle lock.** The backend contract has no read-without-touch option, so each
  vault read (one per TTL) renews a backend's idle-logout timer such as the
  local store's `idle_timeout`; with a TTL shorter than the idle timeout the
  store never idles out.

Config with an explicit `type` rejects unknown keys at startup, naming the field
(`summary.<key>`); a block without `type` keeps ignoring extra keys as before.
`ssh_sign` requests are always HIGH regardless of the model (and are never sent
to it). Everything else uses the model's verdict only; no verdict is HIGH. See
[risk.md](risk.md) for the rubric and the evaluation harness.

## Watchdog (hang detection and self-restart)

A hung broker keeps its port open while every request waits, and Docker's restart policy only acts when the
process exits; an `unhealthy` container is never restarted by plain Docker or Komodo. So the broker watches itself:
a daemon thread takes each lock that every request path goes through (`cfg`, the catalog; `state`, requests and
grants) every 10 s, for at most 1 s, and releases it at once.

* A lock that cannot be taken for 30 s in a row makes `GET /healthz` answer `503 stuck` (it answers `ok` again as
  soon as the lock is free). `/healthz` reads only the watchdog's state, so it still answers while the broker hangs.
* A lock stuck for `stuck_s` makes the broker audit `watchdog_restart` (`lock`, `stuck_s`; the audit write gets 5 s,
  as it may be behind the same hang), print a line on stderr and exit with code 70. `restart: unless-stopped`
  starts it again. In-flight approvals and sessions are lost, as with any restart.

```json
"watchdog": {"enabled": true, "stuck_s": 120}
```

`enabled` (default `true`) and `stuck_s` (default 120, 60 to 3600) are the only options; anything else is refused at
startup. Raise `stuck_s` if the vault is slow enough that a single read or write can hold the catalog lock for minutes.

## Notification transports

A transport only delivers the **link** to the approval page; approving always
happens on that page. Configure one or more under `notify`; a request is
delivered if at least one succeeds.

    "notify": [
      {"type": "ticker",   "ha_url": "...", "ha_token_file": "...", "category": "general"},
      {"type": "telegram", "bot_token_file": "...", "chat_id": "123456789", "allowed_users": [123456789]}
    ]

- `ticker`: Home Assistant `ticker.notify`; delivery is verified, since
  Ticker returns 200 even when it drops a notification. With `ha_hook`
  configured (below) it also renders the quick prompt's buttons (Notifications) and a More options link.
- `telegram`: message with a More options URL button to the approval page. With
  `allowed_users` set it also carries the quick prompt's buttons (Allow for N min or Approve, then Deny) that decide
  the request in the chat (see Telegram action buttons below); without it nothing
  can be approved from inside the chat. The message is edited to
  APPROVED/DENIED/EXPIRED when settled, which removes the buttons.
- `webpush`: browser push, described under Web Push below.
- `apns`: approval prompts to the iPhone app through Apple's push service, described under APNs below.

### APNs (the iPhone app)

The `apns` transport pushes each prompt to every iPhone registered through the approver API
(`ios/ASBApprover/README.md` has the app, the Apple portal steps and the first run; the design is
`docs/proposals/ios-approver.md`). It needs `approver_api` (the app registers and decides through it):

    {"type": "apns", "team_id": "ABCDE12345", "key_id": "KEY1234567", "key_file": "/run/secrets/apns-key.p8",
     "topic": "com.ryangregg.asb-approver.ios", "receipt_s": 30, "resend_unconfirmed": true,
     "actions": {"approve_max_risk": "high"}}

- `team_id`, `key_id`: the Apple team and APNs key ids (10 characters each). `key_file`: the `.p8` key Apple gave,
  read once at startup (a key that is not EC P-256 is refused, naming the field). `topic`: the app's bundle id.
- `receipt_s` (5..300, default 30): how long the broker waits for a prompt's delivery receipt. `resend_unconfirmed`
  (default true): a prompt with no receipt by then is sent once more (same collapse id, so it replaces the first),
  unless the request has settled. Only a device whose receipts reach the broker is followed up: its first receipt
  arms it, and after 3 prompts in a row with no receipt it is no longer followed (`apns_watch_stopped`) until the
  next one arrives, so an iPhone that cannot reach the client API (Tailscale off) is not sent every prompt twice.
  A prompt's receipt nonce is registered before the push goes out, so a receipt faster than Apple's answer counts.
- `actions`: this transport's action policy, as for any transport; without it, `approver_api.actions` (the app
  banners' policy) when that is set, else `notify_actions`, so the app's own check agrees. An iPhone that registered
  the `quick` feature gets the quick prompt (`ASB_Q_*`, see Notifications and `POST /v1/approver/devices`): the main
  button (on a reviewed kind too, answering its review), Deny unless the policy turns it off, More options. An older
  app's buttons follow the Mac app's banner rules (`banner_actions`): Approve and Deny only where both are allowed; a
  request with a review, or one only a page decides, gets More options (or Open to enter value) and Deny. From the
  apps of 2026-12-31 no button asks for the unlock or Face ID (Ryan's decision: no biometric check on an approval
  anywhere); every button works from the Lock Screen.
- Token-based APNs over HTTP/2 (an ES256 provider token, renewed every 50 minutes), priority 10,
  `interruption-level: time-sensitive`, `apns-expiration` at the request's expiry, `apns-collapse-id` the request's
  tag. Each device's pushes go to the APNs service its token belongs to (sandbox for development builds). A push
  Apple refuses with `ExpiredProviderToken` or `InvalidProviderToken` is retried once with a new token, unless the
  current one is under 20 minutes old (Apple refuses renewals more often than that).
- The payload carries the title, the credential names, the request id, its risk level, the device id and a receipt
  nonce. Never the summary, target, details, URL or the shared action token: the app decides through
  `/v1/approver/decide` with its OIDC token (it never carries the token, like the approver app's own target).
- A notice that is not an approval prompt (YOLO mode on or off, a client enrollment) is sent with its own text, no
  buttons, no request id and no receipt nonce, and is never resent.
- When a request settles, each iPhone that got it is sent a silent background push so the app removes the prompt
  (again after a resend that crossed the settling). iOS treats a background push as a hint: it throttles them,
  can hold them for a long time, and never delivers them to an app swiped away in the app switcher. So every prompt
  also lists the requests settled in the last 24 hours (`gone`, the newest 40 ids), and the app's Notification
  Service Extension, which runs for every prompt whatever state the app is in, removes their notifications before
  the new prompt is shown. The background push carries the same list, and opening the app removes every prompt
  that is no longer pending. Between prompts, with the app closed, a stale prompt can stay until one of these
  happens; tapping its button then just says it was already decided. The list lives in memory, so it starts
  empty after a broker restart.
- A device Apple reports gone (410 `Unregistered`) is dropped, unless it registered again after Apple's timestamp.
  Other refusals (`BadDeviceToken`, `DeviceTokenNotForTopic`: a wrong environment or `topic`) are audited
  (`apns_send_failed`) and keep the device, so a config typo does not wipe the registrations.
- `POST /v1/approver/receipt` needs no token: the 128-bit nonce is checked first, so a real receipt is never rate
  limited. Only receipts that match nothing are counted, per peer: past 60 a minute they get 429
  (`apns_receipt_flood`, once).
- Devices live in `apns_devices.json` next to the audit log (mode 0600); their tokens are never shown or logged.
  A file that is not valid JSON is moved aside to `apns_devices.json.corrupt`, not overwritten.
- `notify_presence` holds `apns` like `webpush` while an approval page or the Mac app shows the request.

Audit (all hidden from the agent audit API): `apns_device_registered` (`device`, `environment`, `created`, `name`,
`peer`), `apns_device_removed`, `apns_device_unregistered` (`status`, `reason`), `apns_send_failed` (`device`,
`status`, Apple's `reason` or the exception class, `attempt`), `apns_delivered` (`device`, `alert`, `after_ms`,
`attempt`, and `unconfirmed_since` when it ends a run of missed prompts), `apns_unconfirmed` (`device`, `attempt`,
`after_s`, `resent`), `apns_watch_stopped` (`device`, `missed_in_row`) and `apns_receipt_flood` (`peer`,
`limit_per_min`). `apns_unconfirmed` means no receipt reached the broker: the iPhone may have had the prompt while it
could not reach the client API (no Tailscale).

### Notifier contract

The broker builds one `Notification` per request (in `Broker._push`, via
`notify.make_notification`) and hands it to every transport. Fields: `rid`,
`tag`, `title`, `text` (the full message), `names`, `risk` (`low|medium|high` or
None), `url`, `source`, `summary` (advisory, or None), `expires_at`, `actions`
(list of `Action(id, label)`, Deny before Approve), `action_token` (opaque,
None when no action is offered) and `prompt` (False for a notice such as YOLO
mode's or a client enrollment's: no one waits on a decision, so a transport with
delivery receipts sends it without one and never resends it).

A transport implements:

- `send(n)`: deliver it; raise `NotifyError` on failure.
- `resolved(n, status)` (optional, best effort): the request was
  approved/denied/expired/failed; `n` is the same Notification (built-ins match
  on `n.tag`).
- `supports_actions = ("approve", "deny")` (optional, default none): the action
  ids it can render. Each transport only receives the actions it supports, so
  Telegram gets some only when `allowed_users` is set, and ticker only when
  `ha_hook` is configured. The token exists only if at least one
  transport carries actions; the broker keeps just its SHA-256.
- `action_policy` (optional): per-transport override, see below.

Deprecated: a transport written as `send(title, message, url, tag, names=None,
context=None)` / `resolved(tag, status)` still works. It is detected once, when
registered (`notify.adapt`, also applied when `broker.notifier` is assigned), and
wrapped; `context` is `{"rid", "risk", "action_token"}` and such a transport is
assumed to render both actions unless it sets `supports_actions`. Port to
`send(n)`.

### Action policy

Which buttons a request gets is decided centrally:

    "notify_actions": {"approve_max_risk": "high", "deny": true}

- `approve_max_risk`: `none|low|medium|high` (default `high`); Approve is offered
  when the request risk is at or below it (no verdict counts as high).
- `deny` (default `true`).
- **Allow for N min** (the `grant` action, design v2): a notification also offers the timed approval its card's main
  button makes, exactly where it offers Approve (`approve_max_risk` bounds both; the default, `high`, allows every
  rating). Its kind is `risk` (up to this request's rating) where the card offers it and may be a one-tap choice
  (`Broker.quick_grant_ok`: not on a root command, an unrated request or a request with a warning about which
  machine it is; a request rated high as any other); never `any`, which needs the card's
  second confirmation, and never an Always. Its minutes are the approver's last "Allow
  for" duration (any channel; `approver_prefs.json` beside the audit log), or 30 when that is not one of
  `timed_grants.durations`. The broker fixes both when it sends the notification (`req.notify_grant`): a token
  channel never picks either, and the button is refused (403, token not spent) where none was offered. No grant
  button for a kind no grant covers, or where a notification may not approve (below). It takes Approve's place:
  a token that may make the grant may also approve just once (less than it may already do), but only one main
  button is shown.

**The quick prompt** (`quickprompt.py`). Every quick place shows the same thing: the iPhone's and iPad's banner and
expanded card, the Mac and Linux approver banners, a web push, a Home Assistant (Ticker) notification and a Telegram
message. Each leads with the four facts below, then at most three buttons, in this order:

1. the main one: **Allow for N min** (above) where a timed approval may be a one-tap choice, else **Approve** (once);
   **Open to enter value** for a credential whose value you type on the approval page; none where this place may
   not approve (`approve_max_risk`, or a kind it cannot show);
2. **Deny**, unless `deny` is false;
3. **More options**: the app's full view of the request, or for a notification the approval page. Every other
   choice (a different duration, Always, a host key, session limits, a plan's duration, single proposal entries) is
   there.

A root command and an unrated request get **Approve** (once), never a timed approval, as the main button; a request
rated high is treated as any other (**Allow for N min**, up to high). A request with a warning about which machine it is gets no main button anywhere (a remote command whose host
key changed, whose host is not pinned yet, or whose machine name disagrees with its address; an SSH login whose
machine name disagrees, whose session bind is invalid or for an earlier hop, or whose server name disagrees with a
pinned key or the server directory): the warning is read on the full view.

The approver apps (signed in) offer the main button wherever their full view may approve, a kind with a review
included (a root or remote command, a plan, a proposal, a held WebSocket message, a WebSocket setup change), whatever
its length: the four facts are what a quick place decides on, the full text is one tap away (More options), and the
tap answers the review (see `quick` under the approver app API). A notification that carries the request's single-use
token (web push, Home Assistant, Telegram) never approves a root command, a plan, a policy or guidance proposal, a
held WebSocket message, a credential request or WebSocket setup change, or a remote command with a script, a host key
to compare, a machine-name warning, a command line over 60 characters or something in it that looks like a secret.
It shows **Deny** and **More options** for those, and its token cannot approve them (403, not spent; `decide_via`).

Every prompt leads with four facts (`prompt.py`): the **credential**, what the agent is trying to do (the model's
description where the kind may show agent-influenced text, else a line built from the request: "Read authentik:
/api/v3/providers", "Run `uptime` on frigate (10.0.1.175) as ryan"; marked as AI-written in the apps), the
**risk**, and the **machine** asking (the verified client name, plus its machine-list name when different). Web push
title and body: `{credential} · {Risk} risk`, then `{short description} From {machine}.`, the description prefixed
`AI:` when the model wrote it (at most 32 and 90
characters; never a URL, query string, fingerprint, token or script body). APNs: title `{credential}`, subtitle
`{Risk} risk · {machine}`, body the long description (140 characters).

Precedence, most specific first: the `actions` object inside a `notify` entry
(e.g. `{"type": "webpush", "actions": {...}}`); for webpush only, the older
`webpush.actions` block; then top-level `notify_actions`; then the defaults.
An override replaces the policy as a whole (unset keys take the defaults, not the
global values). Invalid values stop the broker at startup naming the field
(`notify_actions.deny`, `notify[0].actions.approve_max_risk`, ...).

The policy is enforced at decision time, not only in what is shown: a decision
on a token channel (`push`, `ha`) must be one of the actions offered. The token
is shared by all transports, so the allowed set is the union of what any
transport offered; a valid token used for an action nobody offered is refused
403, audited as `decision_refused` (channel and attempted decision, never the
token), and the token is not spent. Dashboard and approval-link decisions are
unaffected.

Per-source rate-limit maps (the HA hook per IP, `/push/event` per user) are
capped at 4096 entries and never refuse a legitimate new caller for being full:
at the cap, expired entries are pruned and, if still full, the entry with the
oldest window start is evicted. The HA hook checks the hook key first (constant
time): a correct key gets the per-IP limit (60/min); a missing or wrong key gets
403 and is limited by ONE shared bucket (120/min across all sources, 429 when
exhausted, one `ha_decide_dropped` audit line per window) that creates no per-IP
state, so bad-key floods cannot lock out Home Assistant.

### Decision channels

Every decision (dashboard `/decide`, approval-link page, `/push/decide`,
`/v1/hooks/ha/decide`) goes through `Broker.decide_via(channel, rid, decision, actor, *,
token=None, always=False, nonce=None, peer=None, client_ip=None, grant_minutes=None, grant_kind=None, ssh_rule=None, ...,
**audit_extra)` -> `(http_status, request)`; `decision` is `approve|deny`. It alone enforces the
single-decision claim, the constant-time token check (spent on match; any
decision kills it), whether `always` may create an Always standing approval and `grant_minutes` (with `grant_kind`
`exact`, `ceiling` or `any`; `exact` when absent; the approver API maps a level 1-2 `grant:<minutes>` to `ceiling`) a timed one (400 for a duration that is not on offer, nothing
claimed; a kind the request does not offer approves it once and is audited `grant_refused`, `reason:
kind_not_offered`, so a card or app a step behind never blocks an approval), and the
audit fields (`channel`, `approver`, `approver_peer`, `approver_ip`, plus
`audit_extra`). Status: 200 decided, 403 bad/missing token, 404 unknown, 410
already decided/expired/token spent. Channels are registered in
`broker.CHANNELS` (unknown channel: `ValueError`); the caller does the channel's
own authentication (SSO header, CSRF/origin, `X-Requested-With`):

| Channel | token_required | may_create_always | may_create_grant | may_create_ssh_rule |
| --- | --- | --- | --- | --- |
| `dashboard` | no | yes | yes | yes |
| `link` (`/a/<nonce>`) | no | yes | yes | yes |
| `push` | yes | no | no | no |
| `ha` (`/v1/hooks/ha/decide`) | yes | no | no | no |
| `telegram` (callback button) | yes | no | no | no |
| `app` (`/v1/approver/decide`) | no | yes | yes | no |
| `yolo` (the broker itself, [YOLO mode](#yolo-mode-approve-everything-for-a-while)) | no | no | no | no |

### Home Assistant action buttons (`ha_hook`)

Approve/Deny buttons on the `ticker.notify` push notification (Home Assistant
companion app actionable notifications). Tapping one makes Home Assistant call
the broker, so nothing is opened. Config:

    "ha_hook": {
      "key_file": "/run/secrets/asb_hook_key",   // or "key": "..." (tests); >= 32 chars
      "allowed_devices": ["device-1"]             // optional
    }

- Without `ha_hook` the endpoint answers 404 and the ticker transport carries
  no actions (buttons require a configured hook). The usual `notify_actions`
  policy decides which buttons a request gets (default: Deny and Approve for
  every risk level).
- The hook key is a dedicated secret, different from the agent client key
  (startup refuses equal keys). It is accepted only on this endpoint, and the
  client key is refused here with 403 and the hook key everywhere else with 401.
- `allowed_devices`: when non-empty, a `device` not listed (or absent) is refused
  403 and audited as `ha_decide_refused`. When empty or omitted every device is
  accepted and one `ha_hook_any_device` warning is logged at startup. The
  device is always recorded as approver `ha:<device or unknown>`; it is
  asserted by the caller, not verified.
- Startup validation names the field: `ha_hook.key_file` (missing, unreadable,
  short), `ha_hook.key`, `ha_hook.allowed_devices` (not a list of strings).

Ticker actions, in the quick prompt's order (title shown on the button):

    {"action": "ASB|grant|<rid>|<token>",   "title": "Allow for 30 min"}   (or ASB|approve|..., "Approve")
    {"action": "ASB|deny|<rid>|<token>",    "title": "Deny"}
    {"action": "URI", "title": "More options", "uri": "<approval page>"}

A value typed on the page puts `{"action": "URI", "title": "Open to enter value", ...}` first instead. The `grant`
decision makes exactly the timed approval the notification offered.

`rid` and `token` are url-safe (about 22 chars each; the id stays under 100
characters). The token is the same single-use per-request token as Web Push; the
broker keeps only its hash. The notification text is unchanged.

The buttons are sent inside the `data` object of the `ticker.notify` call
(`data.actions`), which Ticker passes through unchanged. Ticker's own top-level
`actions` field is only a switch (`category_default` or `none`); the broker never
sets it, and a list there would be rejected by the service schema.

Endpoint, on the client listener (the port agents use):

    POST /v1/hooks/ha/decide
    Authorization: Bearer <hook key>
    {"rid": "...", "token": "...", "decision": "grant|approve|deny", "device": "device-1"}

`device` is optional (empty = absent), max 64 chars of `A-Za-z0-9_.:-`. Body cap 2 KB. Status:
200 `{"ok": true, "decision": ...}` decided; 400 malformed; 403 bad or missing
hook key, wrong token, or device not allowed; 404 unknown request (or hook not
configured); 410 already decided, expired or token spent; 413 oversize; 429 more
than 60 calls/min from one source IP (first drop per window audited as
`ha_decide_dropped`). Responses never include request details. Decisions run
through `decide_via("ha", ...)`: audit `channel: ha`, approver `ha:<device>`,
never a standing approval.

Security: anyone who controls Home Assistant, or holds the hook key plus a
pending request's token, can approve that request. The token is single-use and
dies with the request, and the agent client key can never approve. The client
listener has no trusted-peer allow-list (only the approval listener has
`approval_trusted_peers`), so restrict who can reach port 8800 at the network
level if that matters.

Home Assistant example (placeholders only). `secrets.yaml`: `asb_hook_key`.

    rest_command:
      asb_decide:
        url: "https://broker.example/v1/hooks/ha/decide"
        method: POST
        headers:
          Authorization: !secret asb_hook_key_header   # "Bearer <hook key>"
          Content-Type: application/json
        payload: >-
          {"rid": "{{ rid }}", "token": "{{ token }}",
           "decision": "{{ decision }}", "device": "{{ device }}"}

    automation:
      - alias: Secret broker action buttons
        trigger:
          - platform: event
            event_type: mobile_app_notification_action
        condition:
          - condition: template
            value_template: "{{ trigger.event.data.action.startswith('ASB|') }}"
        action:
          - variables:
              parts: "{{ trigger.event.data.action.split('|') }}"
          - service: rest_command.asb_decide
            data:
              decision: "{{ parts[1] }}"
              rid: "{{ parts[2] }}"
              token: "{{ parts[3] }}"
              device: "{{ trigger.event.data.device_id | default('') }}"

`rest_command` headers are templates, so a secret can hold the whole header value
(`Bearer <key>`); `!secret` is resolved in YAML. An empty `device` counts as absent
(approver `ha:unknown`; refused if `allowed_devices` is set). The companion-app docs do not document `device_id` in the event
data; check the event in Developer Tools before relying on it.


### Approver app API (`approver_api`)

An optional API on the client listener for the approver apps: the macOS menu bar app (macOS 14 or
later) and the Linux tray app (GNOME, Ubuntu 24.04 or later). Both sign you in through your OpenID Connect
identity provider with the same client, show pending requests, post a banner when a request needs a human,
and let you approve or deny. Without `approver_api`
every `/v1/approver/*` path answers 404 and nothing else changes. Config:

    "allowed_user": "you",                        // required: the one person who may approve
    "approver_api": {
      "issuer": "https://idp.example.com/application/o/asb-approver/",
      "client_id": "<client id>",
      "audience": "<client id>",                  // optional, default client_id
      "username_claim": "preferred_username",     // optional, default shown
      "required_group": "asb-approvers",          // optional: must be in the token's `groups`
      "scopes": ["openid", "profile", "offline_access"],   // optional, default shown
      "actions": {"approve_max_risk": "medium"},  // optional: the app banners' action policy
      "api_url": "https://asb-api.example.com"    // optional: the client URL, for apps given the approval site
    }

- `issuer` and `client_id` are required; `issuer` must be an `https://` URL. Unknown keys are
  refused at startup, and the error names the field (`approver_api.issuer`, ...). `allowed_user`
  must be set: the token's `username_claim` must equal it.
- The username claim is the only identity check, so it must be a value users cannot change for
  themselves at the provider. Turn off self-service username changes there (Authentik: the
  "Allow users to change username" setting; Keycloak: "Edit username"). Otherwise any other
  account that can sign in to this client could rename itself to `allowed_user` and approve.
  Also restrict the provider application to your own account (or set `required_group`), so other
  accounts cannot get a token for this client at all.
- `scopes` are what the app asks the provider for (served by `/v1/approver/config`).
  `offline_access` lets the app refresh its token without signing you in again.
- `api_url` is the URL the apps reach the client listener at (the `url` agents use). It lets you type the
  approval site's address in an app: the app finds the client API through the approval site (see "Finding the
  client API" below). It must be `https://` (or `http://` to a loopback host), with no query, fragment or user
  info (none of `@ ? #` or `\`, printable ASCII only); a trailing `/` is dropped. Without it, `/approver/link`
  says it is missing and you type the client URL.
- `actions` has the same shape as the `actions` object of a `notify` entry. For the app's banners
  it replaces `notify_actions` (like a per-entry `actions` object does for its transport), so it can
  offer fewer or more banner buttons than other transports; it changes nothing else. The popover's
  buttons come from each request's `actions` list, and `decide` still accepts only a decision that
  list offers.
- Discovery (`<issuer>/.well-known/openid-configuration`, then its `jwks_uri`) runs at startup
  through the same outbound guard as other operator-configured calls. If it fails the broker still
  starts, logs one `approver_api_discovery_failed` warning, and answers 503 until a refetch succeeds.

#### Security

Anything running as you on the computer where an approver app is signed in can act as the app and approve requests. On Linux it can also read the app's tokens from the keyring (the Secret Service has no per-app access control). Do not run agents on a computer where you approve. ASB exists so an agent cannot approve its own requests; an approver app on the agent's machine undoes that.

- Port 8800 (the client listener) now carries approvals as well as agent calls. The agent client
  key is refused on `/v1/approver/*`, but a stolen approver token works from anywhere that can reach
  the port. The client listener has no trusted-peer allow-list; restrict who can reach it at the
  network level if that matters.
- The identity provider must issue JWT access tokens whose `aud` the broker can match (see Token
  rules). Providers whose access tokens are opaque are not supported. The tested design target is
  Authentik (example below). Notes on others, untested:
  - Keycloak: add an audience mapper to the client so `aud` contains the client id (by default
    `aud` is the string `account`), or set `audience` to what your tokens carry.
  - Okta: the org authorization server puts the org URL in `aud`; use a custom authorization
    server, or set `audience` to the value its tokens carry.
  - Entra ID: expose a custom API scope, list it in `scopes`, and set `audience` to match. Tokens
    for Microsoft Graph cannot be validated by anyone but Graph.
  - Auth0: not supported in this version. Auth0 issues a JWT access token only when the authorize
    request carries an `audience` parameter, and the app does not send one yet.
- An agent that can drive a browser where you are signed in to the identity provider could complete
  the app's PKCE sign-in itself; that is the same power as clicking Approve on the dashboard in that
  browser. Require explicit consent for the approver client at the provider, and keep access-token
  lifetimes short.
- Release builds of the app update themselves (Sparkle, from tagged GitHub releases; see
  `macos/ASBApprover/README.md`). An update is installed only when its zip is signed with the
  `SPARKLE_ED_PRIVATE_KEY` key and the app carries the same Developer ID team, so whoever holds both
  that key and the signing certificate can replace your approver. Guard them together.
- The Linux app updates through apt from a repository each release publishes, signed with the
  `APT_SIGNING_KEY` key, fingerprint `824DB81B5C318063C36D3D6E589D4E4EA9364444` (see
  `crates/asb-approver/README.md`). The secret lives in the `apt-release` environment, which only `v*` tags can
  use, and CI refuses to sign with any other key. Whoever holds that key can replace your approver there; guard
  it like the macOS keys. The app itself only says that an update exists.
- To cut the app off: revoke its sessions (refresh tokens) at the identity provider, or remove
  `approver_api` and restart. Access tokens already issued work until they expire, normally minutes.
- The app's banner shows only the same title and text line as a Web Push notification, never the
  request details. Request text in the app is shown as plain text.
- `session` requests (HTTP and WebSocket sessions) get Deny and Approve; Approve opens the session
  with the limits the agent asked for (shorten them on the approval site, or in an app at API level 5: `choices`). They also get `always` when an
  [Always on the session card](#always-on-a-session-card) is possible: it opens the session and stores a session rule
  bounded by that request.
- Every kind of request can be approved in the app, except a credential request whose value you type. For the kinds
  a notification button cannot decide (`sudo`, `exec`, `ws_message`, `guidance`, `rules`, `plan`, and a `credential`
  WebSocket setup change), an app at API level 2 gets a `review`: the exact text the approval page shows (the whole
  command or script, the host key fingerprints, the whole held message, every proposed entry, the plan's rules).
  The app shows it, and Approve is accepted only with the review's `digest`, so the app approves what it showed;
  if the request changed since, the answer is 409 and nothing is claimed. See "Reviews" below.
- What Approve means for those kinds is the page's most literal choice: a root or remote command runs once as shown
  (an unpinned host key is used once and pinned nowhere), a held message is sent once, a proposal applies every
  entry with the expiry each proposes, a plan runs for the time it asked for. Shorter times, picking entries and
  remembering or replacing a host key are an app's at API level 5 (`choices`, below), else the approval page's. A root
  command, a changed host key, a high plan, every guidance or policy proposal (Apply all), and a WebSocket setup
  change that lets any message type through more easily than now (compared type by type: refused becomes held or
  sent, held becomes sent; turning WebSocket on counts, and so does replacing a preset's blocked types) ask a second
  question in the app first; the broker refuses the approval without it. A remote
  command on a pinned host may also offer a timed grant (**For…**), as its notification does: for that long the
  client's matching commands on that host run without asking.
- Guidance approved in the app (a guidance proposal, or guidance inside a policy proposal) is written only over the
  current text its review showed: if that text changes before the write, the entry fails as `stale` ("changed since
  proposed") and nothing is overwritten; it is not offered for Retry (propose it again). On the approval page a
  changed entry is marked and you may still tick it.
- A credential request that needs its value (`asb request-credential`, a new or a replacement value) stays
  deny-only; its row carries `entry_url`, the approval page where you type the value, and the app shows
  **Open to enter value** (also on its banner).
- An `exec` request whose host check has not finished (or failed) is deny-only in the app until the check is
  ready; its `hold` says why, and the app's long poll wakes when the check finishes.
- An older app (API level 1) still gets the kinds above as deny-only with a `browser_url`. At level 1 an `exec`
  request whose command the `target` line cannot show exactly (a script, or a command it clips or scrubs) is
  deny-only too.

#### Token rules

The broker validates the bearer token itself; the identity provider is not asked per request.

| Check | Rule |
| --- | --- |
| Algorithm | RS256 or ES256 only (never `none`, never HMAC); key chosen by `kid` from the provider's JWKS |
| Size | tokens over 8192 characters are refused |
| `iss` | equals `issuer` exactly |
| `aud` | equals `audience` (default `client_id`); when `aud` is a list it may contain it, or `azp` may equal it |
| `exp`, `nbf` | checked with 60 s of clock skew |
| user | `username_claim` (default `preferred_username`) equals `allowed_user` |
| group | when `required_group` is set, it is in the token's `groups` list |
| URLs | `issuer` and `jwks_uri` must be `https://` |

An unknown `kid` refetches the keys, at most once per 60 s, so a provider can rotate its signing key
and a flood of made-up `kid`s cannot make the broker hammer the provider.

#### Endpoints

All on the client listener; all answers are JSON; request bodies are JSON, at most 4 KB. `PUT`,
`PATCH` and `DELETE` (and the wrong one of `GET`/`POST`) on these paths answer 405; `HEAD` and
`OPTIONS` are not implemented on the client listener and answer 501.

| Request | Auth | Answer |
| --- | --- | --- |
| `GET /v1/approver/config` | none, not rate limited | `{"issuer", "client_id", "scopes", "api_version": 7, "web_url", "apns_topic"}` (4: device `features`; 5: active timed grants on `/pending` and `POST /grants/revoke`; 6: the `risk` and `any` kinds, Always grants, `/pending?api=4` and `always_grants`; 7: `quick` on level 4 rows, `/pending?api=5` and `choices`), so the app only needs the broker URL. `apns_topic` (the iPhone app's bundle id) is there only with the `apns` transport. `web_url` is `approve_base_url` without its trailing `/`, for the apps' **Open broker**; it is left out when that isn't a plain `http(s)://` address (user info, a query or a fragment) |
| `GET /v1/approver/pending?since=<n>&wait=<s>&api=<level>&device=<label>` | bearer token | `{"version": n, "requests": [...], "settled": [...], "yolo": null \| {"until", "remaining_s"}, "grants": [...]}`, oldest first. `yolo` is YOLO mode's deadline (epoch seconds) while it is on; the long poll wakes when it starts or ends. `device` (optional, the same label as on decisions; 400 when invalid) marks that device as long-polling, which its presence needs to count (see Presence). `settled` lists `{"id", "status"}` for requests the app was notified of that settled in the last 15 minutes (at most 50), so the apps can say how a banner's request ended (see "The app as a notification target"). `grants` lists the active [timed grants](#timed-grants-what-to-keep-approving), soonest to end first: `{"id", "kind", "covers", "credentials", "client", "client_name", "minutes", "until", "remaining_s"}` (`covers` is the Policies page's line; standing Always rules are not listed); the long poll wakes when one is made, revoked or ends |
| `POST /v1/approver/decide` | bearer token | `{"ok": true}` (200), or an error below |
| `POST /v1/approver/presence` | bearer token | `{"ok": true}` (200), 400 for a bad body, 429 over the presence limit |
| `POST /v1/approver/displayed` | bearer token | `{"ok": true, "held": bool}` (200), 400 for a bad body. The display ack, see Presence |
| `POST /v1/approver/grants/revoke` | bearer token | Body `{"id"}` (a grant id from `grants`). Ends that timed grant now, as **Revoke** on the Policies page does: `{"ok": true}`, audited as `grant_revoked` by `app:<user>`. 404 when it is not an active timed grant (expired, already revoked, or an Always rule), 400 for a bad body. The apps show active grants under **Timed approvals** with a Revoke button |
| `POST /v1/approver/yolo/off` | bearer token | Body `{}`. Turns [YOLO mode](#yolo-mode-approve-everything-for-a-while) off: `{"ok": true, "was_on": bool}`. There is no route that turns it on |
| `GET /v1/approver/history?limit=<n>` | bearer token | The approval site's History as JSON: `{"requests": [...], "total": n}`, the newest `n` finished requests (default 20, at most 100), newest first. Each has `id`, `mode`, `mode_label`, `credentials`, `what` (the History line: method and URL without its query string, the command, the host), `outcome`, `error`, `risk`, `client`, `summary`, `requested` and `decided` (epoch seconds), `decided_by` (a person, a rule, a grant, YOLO mode; null when nobody), `channel` (where the person decided) and `scope` (what the approval covered: `once`, `for 15 min: this exact request`, `always (a standing rule)`, `denied`, ...). 400 for a bad `limit` |
| `GET /v1/approver/history/request?id=<id>` | bearer token | One finished request as the History pop-over shows it: the row above plus `fields` (`[{"label", "value", "code"?}]`, plain text; never a value, a query string or a purpose), `details` (the retained request details in the pending list's `details` shape, null when none are kept), `details_note` and `timeline` (`[{"event", "ts"}]`). 404 unknown, 409 still pending, 400 bad id. Audited as `request_detail_viewed` (`channel: app`) |
| `GET /v1/approver/devices` | bearer token | `{"devices": [{"id", "name", "environment", "features", "created", "last_ok", "last_error", "last_receipt"}]}` (only with the `apns` transport; 404 otherwise) |
| `POST /v1/approver/devices` | bearer token | register an iPhone: `{"token": <hex>, "environment": "production"\|"sandbox", "name"?, "features"?}` -> `{"ok": true, "id"}`; the same token again updates it. `features` (a list of strings; unknown ones are dropped): `grant` = the app has the "Allow N min" categories, so its prompts that would be Approve + Deny are **Allow N min** + Deny (`ASB_GRANT_DENY_<N>`, N = the approver's remembered duration, 1-60) where a timed `risk` approval may be a one-tap choice (not on a root command, an unrated request or one with a machine warning) and the banner may approve; the button sends the request's `default_grant`. Without it the device keeps `ASB_APPROVE_DENY`. `quick` = the app has the quick prompt's categories: every prompt gets the main button, then Deny, then More options (`ASB_Q_GRANT_<N>` "Allow for N min", `ASB_Q_APPROVE`, `ASB_Q_ENTER` "Open to enter value", `ASB_Q_NONE` no main button; each with a `_ND` twin without Deny), and the push's `asb.q` is the main button: `{"a": <action id>}` (the row's `quick.primary.action`, which the app sends as it is), with `"r"` (the review's digest, sent as `reviewed`) and `"c"` (always false: a review that asks a second question, such as a changed host key, a root command, all of a proposal or a high plan, gets no main button on the push, `ASB_Q_NONE`, since the push cannot show the question its tap would answer; the expanded card shows it and adds the button) for a kind with a review; it takes precedence over `grant`; 400 bad body, 409 over 10 devices |
| `POST /v1/approver/devices/remove` | bearer token | `{"id"}` -> `{"ok": true, "removed": bool}` |
| `GET /v1/approver/machines` | bearer token | `{"machines": [{"name", "addresses", "fingerprints", "note", "source", "updated_by", "updated_at"}], "proposals": [...]}`, the [machine list](#machine-names-the-machine-list) and the agents' waiting proposals |
| `POST /v1/approver/machines` | bearer token | save one machine: `{"name", "addresses": [...], "fingerprints"?, "note"?, "replace_from"?}` (exactly these addresses; `replace_from` renames) or, with `"add": true` and one address, add it to the machine (made if missing): **Name this machine**. -> `{"ok": true, "machine": {...}}`; 400 with `error` for a bad name or address |
| `POST /v1/approver/machines/remove` | bearer token | `{"name"}` -> `{"ok": true, "removed": bool}` |
| `POST /v1/approver/machines/import` | bearer token | a JSON list or `{"machines": [...]}` (body up to 512 KB) -> `{"ok": true, "added", "updated", "unchanged", "problems"}`; 400 when no entry is valid |
| `POST /v1/approver/receipt` | none (the nonce in the push) | `{"id", "device", "receipt", "alert"}` from the app's notification service extension -> 200 `{"ok": true}` when it matches a push (a repeat too), 404 otherwise; `alert` is `shown`, `breaks_focus`, `silenced` or `unknown`. Shares the refused-token rate bucket; the agent client key is refused (401) |

#### Finding the client API

The apps need the client API, but people know the approval site's address. So an app first tries the typed
address as the client API (`GET /v1/approver/config`). Any JSON answer is the client API (its errors are shown
as such); a redirect or a non-JSON answer (a sign-in proxy's login page) means the approval site. The app then
opens `GET <site>/approver/link?state=<state>` in the browser, on the **approval listener**:

| Case | Answer |
| --- | --- |
| identity check fails (not a trusted proxy, or not `allowed_user`) | 403, as every approval page |
| `state` missing, repeated, or not 16-128 of `A-Za-z0-9_-` | 400 page |
| no `approver_api`, or no `approver_api.api_url` | 404 page saying which |
| otherwise | 303 to `asb-approver://link?state=<state>&api_url=<api_url>` (`Cache-Control: no-store`) |

Each answer logs `approver_link` with `status`, `peer` and `client_ip` (hidden from the agent audit API). The
page needs no CSRF token: it changes nothing, and the client URL is not a secret. The app accepts the redirect
only with the `state` it generated for this sign-in (an old tab, another program or a web page opening
`asb-approver://link` cannot steer it), only an `https://` URL (or `http://` to the same computer), and only if
that URL then answers `/v1/approver/config` as the client API itself. The sign-in proxy needs no change: the
page is identity-checked like every other approval page.

`pending`: `since`, `wait` and `api` are plain non-negative integers (400 otherwise). `wait` is capped at
25 s. `api` is the app's API level (default 1; a level above the broker's is served as the broker's newest). The call returns at once when `since` is not the broker's current version (a broker restart
resets it, so an app that remembers an older, larger number does not hang) or when `wait` is 0 or
absent. Otherwise it blocks until the version changes: a request is created, notified, decided,
expires, has its risk or summary arrive, or (for `exec` and `ws_message`) has its host check or held message
change. At most 8 calls wait at once; beyond that the call
answers at once with `Retry-After: 2` and the app should back off.

Each request row: `id`, `mode`, `created`, `expires`, `credentials` (names), `client` (`name`,
`id`), `summary` and `summary_source`, `risk` (`level`, `reasons`), `target` (what the dashboard
shows: method and URL, host, or argv), `target_complete` (true only when `target`, with an http request's
`details`, is everything an approval covers: false for a reviewed kind, whose text is in `review`; for an env command
line the broker cut, or one that runs a script or whose script is not visible; for http that stores the response, or
whose headers or body are not in `details`; for a store with allowed hosts; for a WebSocket session; for an
ssh_sign whose server name contradicts a pinned host key; and for any kind the broker does not name. The iPhone's
expanded notification approves a request with no review only when it is true), `details` (the masked
request-details view, or null),
`notified` (true once a human is really being asked; before that the row is still being assessed),
`banner_actions` (the action ids the banner offered), `actions` (the decisions the app may offer:
`deny`, `approve`, `grant:<minutes>` for each offered duration (levels 1-2: the `risk` kind, "up to this rating",
offered only where the card offers it) or `grant:<kind>:<minutes>` (levels 3 and 4) and `always:<kind>` (level 4)),
and `browser_url`. The older `always`, `always_script` and `always_scope` are no longer sent. Text fields are cleaned of control and invisible characters and capped (the summary
at 500 characters); no secret value is ever in a row.

At level 2 each row also has `review` (or null), `hold` (or null) and `entry_url` (or null):

- `review`: `{"text", "approve_label", "confirm", "digest"}` for a kind listed above while it can be approved.
  `text` is plain text with every character outside printable ASCII (tab, non-ASCII, invisible) as `<U+XXXX>`;
  newlines are line breaks, except inside a command or a one-line agent field (a note, a plan's task, a rule's
  stored form), where they are shown as `<U+000A>`; spaces are shown as they are (never collapsed). Multi-line agent text (a script, a held message, guidance, a GraphQL document) is shown
  with every line behind a `| ` gutter, so none of it can pass for the broker's own lines. It is never clipped: a
  review over 64 K characters is not sent, and `hold` sends you to the approval page instead. `approve_label` is
  the Approve button's text ("Run as root", "Approve once", "Send once", "Apply all 3", "Approve plan: 2 rules",
  "Apply this setup"). `confirm` is a question the app asks before approving, or null. `digest` is a SHA-256 over
  the request id, text, label and question.
- `hold`: why a kind listed above cannot be approved in the app right now (the host key is being checked or could
  not be read, a guidance entry changed since it was proposed, the review is too long); `actions` is then
  `["deny"]`.
- `entry_url`: for a credential request that needs its value, the approval page where it is typed.

At level 4 (the approval options, "Standing approvals" below) a row offers each kind the card offers, timed as
`grant:<kind>:<minutes>` and Always as `always:<kind>` (`risk` or `any`; a session too), and carries `grant_labels`
and `always_labels` (`{kind: what it covers}`, the card's words, for example "anything with this credential rated low
or lower: web calls, …") and `grant_confirm` and `always_confirm` (`{kind: question}`, for `any`: the apps ask it
before sending). The apps compose no policy wording of their own. Level 3 (the apps of before 2026-12-30, which know
the kinds `exact`, `ceiling`, `host`, `any` and `root`) gets the same timed offer with `risk` under the id it knows,
`ceiling` (`root` on a root command), its labels keyed the same way, and no Always.
Level 3 and 4 rows also carry `prompt` (`{"credential", "description", "short", "ai", "risk", "machine"}`: the four
facts above; `ai` true when the description is the model's, unverified), `default_minutes` (the approver's last "Allow
for" duration, or 30) and `default_grant` (the action id the main **Allow for** button sends: `grant:risk:<m>`, at
level 3 `grant:ceiling:<m>`, or null).

Level 4 rows also carry `quick`, the quick prompt (see Notifications) the app shows on its banner and expanded card,
decided by the broker so every app shows the same: `{"primary": {"action", "label"} | null, "deny": "Deny" | null,
"more": "More options"}`. `primary.action` is the level-4 action id the main button sends as it is
(`grant:risk:<m>` with label "Allow for N min", or `approve` with "Approve"), or `enter` ("Open to enter value": open `entry_url`). `primary` is null where the banner's
policy (`approver_api.actions`, else `notify_actions`) or the request does not allow an approval there (a held
review too); `deny` is null when the policy turns Deny off. For a kind with a `review`, `primary` also has `reviewed`
(the digest to send) and `confirm` (the review's second question, or null): the tap answers the review, so the app
sends `reviewed` and, when `confirm` is set, `confirmed: true`. That is so whatever the review's length: the quick
place decides on the four facts (Approve is never hidden because the details do not fit), and its More options opens
the whole text. "More options" opens the app's full view of the request.

Level 5 (`/pending?api=5`) rows also carry `choices`, the choices only the approval page used to offer, so the
apps' full view can make every choice but typing a value (`appchoices.py`); only the keys that apply are present:
`exec_host` (a new or changed host key: `options` [`once`, and `remember` for a new host or port, or `replace` for
a changed key, where the credential can store it], `not_offered` (why not, or null) and `replace_confirm`, the
second question before a pinned key is replaced), `session_limits` (`{"ttl_s": {"min", "max"}, "max_calls":
{"min", "max"}}`: the approver may only shorten), `plan_durations` (`[{"seconds", "label"}]`, the requested length
first), `entries` (a guidance or policy proposal: `[{"index", "label"}]`, in the review's order, with `apply_confirm`, the
second question to ask instead of the review's `confirm` when only some are picked) and `rules_expiry`
(a policy proposal: `[{"value", "label"}]`, `""` as proposed, a number of days only shortens). `POST /decide` takes
them as `choices` beside an approval: `{"exec_host": "once"|"remember"|"replace", "confirm_replace": true,
"session_limits": {"ttl_s", "max_calls"}, "plan_granted_s": <seconds>, "apply": [<index>, ...], "rules_expiry":
"30"}` (a reviewed kind still needs its `reviewed` digest and `confirmed`). The broker checks each exactly as for the
page's form; a choice that does not apply to the request, or one the page would refuse, is a 400 and claims nothing.

`banner_actions` (for the apps before `quick`) never includes `approve` for a row with a `review`, or for a kind a
notification button cannot decide: a banner cannot show the review. It does include `deny` for every kind when
`approver_api.actions` allows Deny (the default), so a banner Deny always reaches the broker. Those apps put a
**Review…** button (or **Open to enter value**) on such a banner, which opens the app on the request (or the value
page), and Deny beside it only when `banner_actions` has it. A token-carrying transport (push, Home Assistant,
Telegram) gets only Deny for these kinds.

A 409 (or a guidance change) wakes the long poll, and the apps fetch the list again at once (`wait=0`), so the new
review or its `hold` shows right away. A confirmation dialog approves the review it was opened on: the app sends that
review's `digest`, so a review that changed while the dialog was open is refused with 409.

`decide` body: `id`, `decision` (`approve` or `deny`), and optionally `grant_minutes` with `grant_kind` (`risk` or
`any`, level 4; `ceiling`, `root` or `any`, level 3; without it a grant is `risk`), `always: true` with `grant_kind`
(an Always of that kind, level 4), `rule_scope` (ignored: every lasting choice is for this client), `device`, `reviewed` (the row's `review.digest`),
`confirmed` (`true` once the app asked the review's `confirm` question) and `choices` (level 5, above). Unknown keys,
`grant_minutes` together with `always`, and any of them, `reviewed`, `confirmed` or `choices` with `deny` are refused
(400). An approval of a
row with a review needs `reviewed`, and `confirmed` when the review has a question (400 otherwise); a `reviewed`
that no longer matches is 409. It goes through `decide_via("app", ...)` with the same checks as the page.

| Status | Meaning |
| --- | --- |
| 200 | decided |
| 400 | malformed body, or an action that request does not offer |
| 409 | the request's review changed since the app showed it, or it can no longer be approved in the app (nothing is claimed; look again) |
| 401 | missing or refused token (with `WWW-Authenticate: Bearer`), or the agent client key was sent |
| 404 | unknown request id |
| 410 | already decided or expired (for example, decided on your phone first) |
| 413 | body over 4 KB |
| 429 | rate limited (`Retry-After: 60`) |
| 503 | the identity provider's keys are unavailable (`Retry-After: 30`) |

Rate limits: valid tokens get 60 requests per minute per source IP. Missing or refused tokens share
ONE bucket of 120 per minute across all sources, with no per-source state, so a flood of bad tokens
cannot lock the app out (the same pattern as the Home Assistant hook).

#### The app as a notification target

When `approver_api` is set the broker adds an internal `app` notify target. It is reached after
assessment and auto-approval, like every other transport, so a banner appears only for a request a
human must decide. It is never held back by `notify_presence`. It does not carry the single-use
action token, so it never widens what a Web Push, Home Assistant or Telegram button may do. A
decision from the app goes through the `app` channel (see Decision channels). If every real
transport fails but the app received the request, the request stays pending (you can decide it in
the app) and a `notify_failed` warning is logged with the transport types and error classes.

When a request leaves the list and the app did not decide it, its banner is not just removed: both apps
replace it with one that says how it ended, from `settled` (`Expired: <credentials>`, `Approved elsewhere:
...`, `Denied elsewhere: ...`, or `No longer pending: ...`; without `settled`, an older broker, a request
past its expiry counts as expired). The replacement has no buttons and does not alert again. A "decided
elsewhere" one is removed after 10 s, so the outcome does not sit on a locked screen; an expired one stays
until dismissed, and is also kept under **Missed** in the app's window (newest first, at most 20, until
**Clear** or sign-out; a session that lapses keeps it, so the list, with the credential names of those
requests, stays in the window while signed out until **Clear**), so a prompt that came and went while you were away
is still visible. The Linux app's log is created 0600 in a 0700 directory.

Check-ins: each device's long polls are tracked (in memory). The first poll from a device since the broker
started, or the first after it went quiet, writes `approver_app_connected`; a device with no poll open for
more than 60 s writes `approver_app_silent` once (a monitor thread looks every 15 s). The Requests page
shows "Approver app last seen <device> <time>" for up to five devices (or that none has checked in since
the broker started), and Settings > Broker shows the same under **Approval prompt delivery**.

Each app keeps its own log of the same story from its side: the feed losing or regaining the broker,
sign-in state, each banner posted or replaced and display acks that failed. Ids and outcomes only, never
a token or a request's details. On the Mac it goes to the unified log (subsystem
`io.github.rgregg.asb-approver`: Console.app, or `log show --last 1h --predicate 'subsystem ==
"io.github.rgregg.asb-approver"'`); on Linux to `~/.local/state/asb-approver/approver.log`
(`$XDG_STATE_HOME` when set), capped at 512 KB with one older file (`approver.log.1`).

To see the polls from the proxy's side, turn on its access log for the client API's site. In Caddy:

```caddyfile
broker-api.example {
    log {
        output file /var/log/caddy/asb-api.log
    }
    reverse_proxy 127.0.0.1:8800
}
```

Caddy logs request headers, but since v2.5 it blanks `Authorization`, `Proxy-Authorization`, `Cookie`
and `Set-Cookie` unless the global `log_credentials` option is on. Check both before turning it on,
since every app call carries a bearer token. This is a change to your proxy, not to the broker. A healthy app shows a
`GET /v1/approver/pending` about every 25 s.

#### Presence

While you are active at the computer, the app counts as presence for `notify_presence`: the screen is
unlocked and there was keyboard or mouse input within the last 120 s. The app sends
`POST /v1/approver/presence` with `{"active": true, "device"?}` about every 10 s while active, and
`{"active": false}` at once when you go idle or lock the screen. It follows the same expiry rules as
the approval page's heartbeat, shares its per-user rate limit (429 when exceeded), and is not
presence merely because the app is running. With `notify_presence.enabled` false the call is
accepted and ignored. The endpoint needs the approver's OIDC token, so an agent's client key cannot
fake presence.

An app's presence counts only while that device is long-polling: its `/pending` names it with `device=`, and
a poll is open or was answered in the last 10 s. An app that is signed out, asleep or offline, or an older app
that does not send `device`, holds nothing however recently it said it was active.

Presence alone holds a notification for at most `notify_presence.ack_s` (5 s). After posting its banner the
app sends the display ack `POST /v1/approver/displayed` with `{"id", "device", "alert"}`, where `alert` says
whether the banner can be seen:

- `shown`: posted, and nothing is known to hide it (Linux: GNOME with Do Not Disturb off);
- `breaks_focus`: posted at a level meant to get through Focus (macOS: time-sensitive, when the running build
  carries the entitlement and the app's Time Sensitive Notifications setting is on). This is inferred from the
  app's own settings, not confirmed: macOS does not tell an app whether a Focus is on or whether that Focus allows
  time-sensitive banners. The Linux app never sends it;
- `silenced`: posted, but notifications are off or hidden for this app (Linux: GNOME with Do Not Disturb on);
- `unknown`: posted, and the app cannot tell whether a Focus hides it (macOS without the entitlement or the
  setting; Linux outside GNOME).

Only `shown` and `breaks_focus`, from a device that is present and long-polling, keep the other
notifications held (`"held": true`); see "Holding notifications while a page is open". Because an app's ack
is a best case, an app alone holds them for at most `app_hold_s` (20 s). If the device holding them later
acks the same request with `silenced` or `unknown` (its settings changed), they are handed to another device
that acked it or sent at once.

#### Audit

The approver is recorded as `app:<username>`, with `channel: app`, `device` (a label chosen by the
app: at most 64 characters of `A-Za-z0-9_.:-`, asserted not verified), `approver_peer` (the
connecting address; `approver_ip` is null, since the client listener reads no proxy header) and `token_id`
(the token's `jti`, or the first 16 hex characters of its SHA-256). New events, all hidden from the
agent audit API:

- `approver_auth_refused`: `reason` (`missing`, `malformed`, `alg`, `signature`, `issuer`,
  `audience`, `expired`, `user`, `group`, `jwks_unavailable`), `peer`, and `suppressed` (refusals
  with that reason swallowed since the last line). At most one line per reason per 60 s; never the token.
- `approver_rate_limited`: `peer`, `limit_per_min`.
- `approver_api_discovery_failed`: startup discovery failed.
- `approver_link`: the approval site's `/approver/link` page answered an app (`status`, `peer`, `client_ip`).
- `notify_failed`: only the app received a request and the real transports failed.
- `approver_app_connected`: `device`, `peer`, `first` (new since the broker started), and `silent_s` when
  it comes back after going quiet. One line per connection, not per poll.
- `approver_app_silent`: `device`, `last_seen` (Unix seconds), `silent_after_s` (60).

#### Example: Authentik

Create an OAuth2/OpenID provider (placeholders; adapt names to your install):

1. Client type **Public**, so no secret is stored on the Mac. Copy the generated client ID into
   `client_id`.
2. Redirect URI (strict): `asb-approver://callback`. The app always uses PKCE (S256).
   Grant types: `authorization_code` and `refresh_token`. A provider created through the API
   starts with an empty list, which refuses every sign-in. Authentik then cannot redirect the
   error to the app's custom scheme and shows only "Bad request". Its event log shows a
   `suspicious_request` "Unsafe redirect"; that is the symptom, not the cause.
3. Signing key: an RSA key (RS256). Authentik issues JWT access tokens.
4. Scopes: `openid`, `profile`, and the `offline_access` scope mapping (so refresh tokens are
   issued); add the `groups` scope mapping if you use `required_group`.
5. Create an application for it with slug `asb-approver` and bind your user (or a group) to it.
6. The issuer is shown on the provider page, like `https://idp.example.com/application/o/asb-approver/`
   (use it exactly as shown, trailing slash included).

### Telegram action buttons (`allowed_users`)

The quick prompt's buttons on the Telegram message (Notifications): **Allow for N min** or **Approve**, then
**Deny**, then the **More options** link (**Open to enter value** first for a value typed on the page). The broker long-polls
`getUpdates` (only `callback_query` updates) over an outbound connection, so
nothing listens for Telegram and no path is opened through the SSO proxy. The bot
must not have a webhook set (Telegram then answers `getUpdates` with 409, logged
once as `telegram_poll_error` `conflict`). Config, inside the `telegram` entry:

    "allowed_users": [123456789]      // Telegram numeric user ids, 1 to 20

- Without `allowed_users` (or with an empty list) the transport is link only and
  no polling runs. Startup refuses anything but a list of positive integers
  (`notify[i].allowed_users`), and with `allowed_users` set, a `chat_id` that is
  not numeric (`notify[i].chat_id`; a tap reports the numeric id, so an `@name`
  would never match).
- Buttons follow the usual action policy; a per-entry `actions` object narrows
  Telegram alone, e.g. `{"approve_max_risk": "medium"}` for Deny only on high risk.
  The kinds no notification approves (see the quick prompt under Notifications: root
  commands, plans, proposals, held WebSocket messages, credential requests and WebSocket
  setup changes, remote commands with a script, a long or secret-looking command line,
  and any request with a warning about which machine it is) get Deny only. A tap never creates an Always or SSH rule;
  **Allow for N min** makes exactly the timed approval the broker put on the message.
- Button data is `ASB|<grant|approve|deny>|<rid>|<token>` with the same single-use
  token as Web Push and the HA hook (at most 64 bytes; if it would be longer the
  message is sent with the link only).
- A tap counts only if it comes from a listed user, in the configured chat, on the
  message the broker sent for that request, for a button that message shows. It is
  then decided through `decide_via("telegram", ...)` with approver
  `telegram:<user id>`. Anything else decides nothing and is audited as
  `telegram_decide_refused` with `reason` (`malformed`, `user`, `chat`, `message`,
  `action`, `settled` for a tap on a message whose request was already decided or
  expired, or `status` with the decide `status` and `rid`) and `user`; at most
  10 such lines a minute, the rest counted as `suppressed` on the next one. A wrong
  token is logged once, by `decide_via`, with `status: 403`. The token and button
  data are never logged.
- The tap is answered with a fixed toast: Allowed, Approved, Denied, Already decided or
  Not allowed.
- Poll failures back off (1 s doubling to 60 s) and are logged as
  `telegram_poll_error` with a fixed `error` (`unauthorized`, `conflict`, `http`,
  `network`, `internal`); the bot token is part of the API URL and never appears.

Security: whoever controls a listed Telegram account can approve any request that
gets buttons, without the SSO session the approval page needs. Bot chats are not
end-to-end encrypted, so the request text (secret names, method, URL, summary)
is stored on Telegram's servers, as it already is for the link-only message.
Telegram cannot approve the kinds above (it may deny them), create an Always, or
make any timed approval but the one on the message. Buttons from before a broker restart are
refused (`message`).

Messages cross whatever service carries them and include secret names, the
method and URL, and the approval link (single use, expires with the request,
and useless without your SSO session).

## Storing and updating credentials

(To have a **human** supply a brand-new secret so it never passes through the agent, see
[Credential requests](#credential-requests-the-agent-asks-the-human-supplies-the-value).)

An agent can add or rotate credentials. Rotating always needs a fresh approval;
creating a new one does not unless `store.create` is `prompt` (below):

    printf '%s' "$NEW_TOKEN" | asb store myapi --hosts api.example.com [--field notes] [--item "Vault item"]
    printf '%s' "$NEW_TOKEN" | asb update myapi

- **The value is only read from stdin** (or a hidden prompt on a terminal), never
  an argument, and it is never written to the audit log, notifications, the
  approval page (which shows only its size) or the config.
- **`store` creates** a vault item in the configured organization/collection, with
  the hosts you pass in its `broker` metadata (`approval: prompt`). There is no separate list to keep in sync.
- **`update` replaces** the value of an existing secret's field. The replaced
  value is kept in the item's `previous_value` field for rollback.
- **`update --add-host H[,H]` / `--remove-host H[,H]` changes the allowed hosts**
  of an existing credential and nothing else (no value is sent; rotate the value
  in a separate update). It is always a human decision: never auto-approved,
  whatever the credential's `approval` says, never covered by an `auto_approve`
  rule or an Always button, and always rated high. The card shows the hosts
  added, the hosts removed and the list after. A credential keeps at least one
  host (at most 10), the new hosts pass the same destination checks as `store`,
  and an SSH key's hosts are not changed this way. The change applies only if
  the credential's hosts are still what they were when the agent asked. For a
  Login item the vault item's websites follow: removed hosts' URLs go, `https://HOST`
  is added for each new host, and URLs for other hosts are left alone.
  The broker applies the change to what the vault holds at that moment and
  reports it done only after reading the vault again and finding the new hosts
  there; the client prints `updated: NAME may now be used against ...` only when
  that answer shows every added host and none of the removed ones (otherwise it
  exits 3). `asb audit` shows the change as `hosts_added` / `hosts_removed` on
  the `requested` and `stored` events (their `field` is the variable's field,
  for example `notes`: no value is written).
- **`update --pin-from HOST[:PORT][,HOST]`, `--tls-fingerprint sha256:HEX [--host H]`
  and `--tls-verify ca` change the TLS pin** (`tls_fingerprint`) of an existing
  credential and nothing else (added in `asb` 1.4; the request is `op: update` with
  `tls_pins: [{"host"} | {"fingerprint", "host"?}]`, `keep_old_pins` or
  `tls_verify: "ca"`). Like a host change it is always a human decision: never
  auto-approved by `approval: allow`, an `auto_approve` rule, an Always or a timed
  grant, or YOLO mode; always rated high, by code (no model rates or describes
  it); and the prompt's line is code-built ("Change the TLS pin of NAME for
  HOST:PORT"). Like a changed SSH host key it is an identity warning
  (`quickprompt.identity_warning`): no quick place (banner, notification, an
  app's quick prompt) offers Approve, only Deny and More options; it is approved
  on the full view, where the old and new pins are side by side (on the web card
  next to the facts, not under Advanced). With `--pin-from` the
  broker connects to the host itself (through the destination guard, rate-limited
  like the credential editor's certificate fetch, nothing sent) and proposes the
  sha256 of the certificate it presents, so the agent never chooses the pin; this
  is the preferred form. The read happens before anyone approves, so it reaches
  only a `host:port` the credential's allowed hosts name, or port 443 of a host
  they name (never another port of a bare name), and only for a client that may
  make a request now (active, under the pending cap); each client has its own
  read budget, apart from the credential editor's. Without a port, the port the
  host's entry names (else 443). A fingerprint the agent gives (`--tls-fingerprint`,
  for the one host, or the one named by `--host`) is checked the same way and the
  check fails closed: refused if the server presents a different one (the refusal
  names the one it presents) or cannot be read. An agent re-pins a pinned
  credential (or pins one whose `tls_verify` is false); it cannot pin a credential
  that verifies the certificate chain, since that would turn the CA and host name
  checks off (a human does that in the credential editor). Pins are one set per
  credential (any host may present any of them), so the new pins replace the old
  ones and must cover every allowed host; `--keep-old-pins` keeps the current pins
  as well. `--tls-verify ca`
  drops every pin (and `tls_verify: false`): the certificate must then chain to a
  certificate authority the broker trusts and match the host name; the card warns
  that a self-signed certificate will then be refused. The card and an app's
  `target` show the credential, each host with its new pin and where it came from,
  the pins now and the pins after, and every host of the credential (all of them
  accept the pins after). A pin replaces `tls_verify: false`. The change applies only if the credential's
  pins, verification and hosts are what they were when the agent asked, is written
  to what the vault holds then (with `tls_changed: {by, at}`), and is reported done
  only when a fresh read of the vault shows it; the client prints
  `updated: NAME is now pinned to sha256:...` only then (otherwise it exits 3).
  `asb audit` shows `tls_mode`, `pins_before` and `pins_after` on the `requested`
  and `stored` events.
- **`asb http MGMT METHOD URL ... --store-as NEW=json:$.a.b --hosts H[,H] [--var V]`
  mints a credential.** For a management API that creates keys (OpenRouter's
  `POST /api/v1/keys`, a provisioning endpoint), the broker makes the call with
  MGMT, takes the value at `json:$.a.b[0]` (dotted keys and indexes, as
  `--capture`) or `header:NAME` from a 2xx answer, and stores it as the new
  credential NEW exactly as `asb store` would (same name, host, destination,
  variable and vault-item checks, a Secure Note with the value in `notes`,
  `approval: prompt`). The request body carries `"store_as": {"name", "from",
  "hosts", "var"}`.
  - It is always a human decision: no `auto_approve` rule, `approval: allow`
    policy, timed grant or Always button releases it, and it is rated high. The
    card says **CREATES A NEW CREDENTIAL**, with the name, where the value comes
    from, its hosts, variable and vault item.
  - The answer carries `stored: {name, op: "create", hosts, vars}` and the
    response with the new value masked in the headers and body. When nothing is
    stored (not a 2xx answer, the path or header is missing, the body is not
    whole JSON text, the value is shorter than 8 bytes, the name was taken
    meanwhile, a vault error), the answer carries `store_error` with the reason
    and the response **headers and body are withheld** (`body_withheld: true`),
    since they may hold the value where the agent did not point; the client exits 3.
  - Not with `--session`, `--plan` or `-o`. The value is never logged or
    audited: `requested` records `store_as` and `store_as_hosts`, `stored`
    records `created` (the new name), `op`, item, field and size, and a failure
    records `mint_not_stored` with the reason.
  - Without this, an agent that needs to mint (or to copy a value into another
    system when no single host allows both credentials) uses env mode with a
    script that prints only a status; see `asb guide` ("Minting a credential").
- **Item types:** `--field password` creates a Login item and `--field notes`
  (the default) a Secure Note; any other name is a hidden custom field. In
  the item's metadata a var may omit `field` (or say `"auto"`): reads and updates then
  use a Login's password or a Secure Note's text, whichever the item is.
- **Several values in one item:** put `KEY=value` lines (or a JSON object) in
  the note, then map each value to its own variable with a `key`:

      "vars": {"APP_ID":     {"item": "Example App", "key": "CLIENT_ID"},
               "APP_SECRET": {"item": "Example App", "key": "CLIENT_SECRET"}}

  The item is read once per request. A missing key fails the request without
  echoing values. `update NAME --var APP_SECRET` rewrites only that key and
  leaves the other lines (and comments) as they were; the whole previous text
  goes to `previous_value`.
- **`store --keys` creates such a credential in one step.** The value on stdin is `KEY=value` lines or a
  JSON object with 2 to 20 keys; it is stored as given (comments included) in one item, and each key becomes a
  variable of the **same name** mapped with `key` (request body `"keys": true`). So keys must look like
  `MY_TOKEN` and may not be names that change how processes run (`PATH`, `LD_*`, ...). A repeated key, an
  empty value or a JSON value that is not a string is refused (400), with `--var` or `--ssh` too, and on an
  update. Errors name at most a key, and only when it is a plain name; never a value. The card and the
  `stored` event list the variable names (`var_names`), and the result has `stored.vars`. The usual store
  policy applies (create is `policy:auto-create` unless `store.create` is `prompt`).
- **Create needs no tap** (it is always rated low: it cannot read or change
  anything that exists, and the new secret still prompts on every use). It is
  recorded as `policy:auto-create`; set `"store": {"create": "prompt"}` to ask
  instead. **Update always needs a human**, regardless of a secret's `approval`
  policy, and is never eligible for Always.
- **No half-finished state:** if the config cannot be written after a create, the
  new vault item is removed again.
- Needs a vault account that can edit the target collection, and (when the
  vault has several) `backend.organization` / `backend.collection` to say where
  new items go. With `backend.personal: true` (Bitwarden/Vaultwarden) new items are
  created in the account's own vault instead, with no organization or collection;
  adoption is scoped to items that have no organization, and the setting cannot be
  combined with `organization` or `collection`. Use TLS in front of the client API: the value crosses it.

## Approving from the web UI

The approval listener serves a small web app with three tabs: **Requests**,
**Policies** and **Settings**. **Requests** (`/`) is a live list of pending
requests, each with **Approve** and **Deny** side by side (Deny is solid red) and, where
the usual rules allow it, an **Automatically approve...** row of **5 min / 15 min
/ 30 min / Always** chips (the configured durations; *Always* asks for a
confirmation first), and below it the most recent decisions as a list. A
history row opens a pop-over with everything recorded for that request (see
[Request history](#request-history)); **Search and filter all history** expands
the same list in place. It is for when you cannot approve from a notification: open the site, sign in
through your SSO, decide. New requests appear within a few seconds, the tab
title shows how many are waiting, and with scripting disabled the same forms
still work as ordinary page loads.

It uses the same decision path as the push link (atomic claim, identity check,
standing-approval eligibility, audit), recorded with `channel: dashboard`. Because
one signed-in session can now decide many requests, decisions are additionally
protected against cross-site requests:

- every decision carries a per-user token the page was rendered with, and a
  request without it is refused and audited (`csrf_refused`);
- `Origin` must match `approve_base_url` (or an `approve_extra_origins` entry, below) and
  `Sec-Fetch-Site` must be same-origin, so set `approve_base_url` to the exact public URL of
  this site;
- the page never contains a request's approval nonce (it decides by request id);
- a per-response Content-Security-Policy allows only the page's own script
  (`script-src` nonce), `connect-src 'self'`, and no framing.

### `approve_extra_origins`

| Key | Type | Meaning |
|---|---|---|
| `approve_extra_origins` | list of strings, at most 4, default none | Additional origins the approval site is reached under, for example `["https://secrets.lan.example.com"]` while `approve_base_url` is the public name |

Each entry is exactly `https://host[:port]` or `http://host[:port]`: no path, no wildcard, no
user info. A POST is accepted when its `Origin` is the primary (`approve_base_url`) or an
exact match of a listed extra (scheme, host and port; the host is case-insensitive; no suffix
or prefix matching, so `https://evil-host.example` and `https://host.example.evil.com` are
refused). Everything else about the check is unchanged: `Sec-Fetch-Site` must be
`same-origin` or `none`, a `null` Origin is refused, and a request with no Origin is held to
the per-user CSRF token as before. An invalid entry, a non-list value or more than four
entries stops the broker at startup with `config error: approve_extra_origins...`.

Extras only widen the Origin check. Links in notifications, the Web Push VAPID subject and
every other generated URL keep using `approve_base_url`; the manifest, service worker scope
and push payloads are origin-relative or carry no URL, so each origin serves its own copy.

The Revoke buttons on the Policies tab and on the credential pages use the same token.

The approval listener trusts the identity header, so it must only ever hear from
your SSO proxy. Besides not publishing its port, set
`"approval_trusted_peers": ["172.23.0.0/16"]` (the proxy's network) and it
refuses every other peer with a 403 before looking at any header. This matters
more now that the dashboard can decide many requests: a caller that could reach
the listener and forge the header would otherwise be able to list and approve
them all.

Peer trust, in order: `"approval_trust_any_peer": true` trusts everyone (the old behaviour; a loud warning
is logged at every start); otherwise loopback, link-local and every address of the broker's own host or
container are **never** trusted, whatever `approval_trusted_peers` lists; then `approval_trusted_peers`
if set; else, if `approval_proxy_secret_file` is set, any other peer (the secret is the check); else NOBODY:
the listener fails closed (403 to everything, a `config_error` and an ERROR log line at start, no crash).
`approval_proxy_secret_file` (+ optional `approval_proxy_secret_header`, default `X-ASB-Proxy-Secret`)
makes every approval-listener request carry that header with a constant-time-equal value, in addition to the
peer rule when a peer list is set. The secret is deleted from any agent-supplied outbound header, masked in every
response, and never written to the audit log, logs, status or errors. `/push/decide`, `/presence` and
`/push/event` also require an `Origin` header (a browser sends one on every same-origin POST, from the page and
the service worker alike), with no exemption: the proxy secret does not excuse a missing Origin (only the test-only
loopback switch relaxes it). The notification link page `/a/<nonce>` carries a CSRF token too: its GET issues the
cookie and renders the hidden field, and its POST needs a valid token, the matching cookie and an Origin header
that is ours (the nonce stays a capability; this is defence in depth). Setup has the Authentik recipe. The
dashboard's CSRF token is bound to an HttpOnly, SameSite=Strict cookie the first page load issues (see
"Security notes" below), and both listeners refuse any request carrying the broker's own egress marker
header (`X-Secret-Broker-Egress`, added to every outbound call).

### The iOS home-screen app: layout, sign-in expiry and recovery

Every page with the header carries the same shell, so the site works as an iOS home-screen web app.

- **Safe areas.** The viewport is `viewport-fit=cover`; the header is an opaque surface (the same
  colour as the cards, light and dark) padded by `env(safe-area-inset-top)` and the left/right
  insets, the page bottom, the tab bar and the History pop-over bottom sheet by the other insets.
  Every `env()` has a `0px` fallback, so a normal browser tab renders exactly as before.
- **Meta tags.** `apple-mobile-web-app-capable` and `mobile-web-app-capable` are `yes`,
  `apple-mobile-web-app-status-bar-style` is `default`, `apple-mobile-web-app-title` is `Secret Broker`,
  and `theme-color` is `#ffffff` (light) and `#161b22` (dark), the header surface in each scheme.
  `default` was chosen over `black-translucent` on purpose: the page starts below an opaque system status
  bar, so nothing of ours is ever drawn under the glass and the clock and battery are always legible. The
  CSS already pads the header, so `black-translucent` can be tried by changing that one tag.
- **Icon and manifest.** `<link rel=apple-touch-icon>` carries a 180x180 PNG inlined as a `data:` URI (no
  extra request, so it cannot be blocked by the SSO redirect). The same PNG is served at
  `/apple-touch-icon.png`, and `/manifest.webmanifest` (`display: standalone`, `start_url` and `scope`
  `/`) is linked with `crossorigin=use-credentials` so the browser sends the SSO cookie. Both are served
  by the approval listener behind the same peer and identity check as every page (like `/sw.js`). The only
  CSP change is `manifest-src 'self'`. The PNG is generated by `tools/make_icon.py` into
  `secret_broker/icon.py`.
- **Signed out.** The page scripts (the card poll, the History and detail fetches, the presence heartbeat,
  the audit beacon) use `redirect: 'manual'`. A response counts as *signed out* when it is an opaque
  redirect (`type: opaqueredirect`, status 0), a followed redirect, a 401 or 403, an HTML page where a
  204 or JSON was expected, or a 200 without `id=cards` where the card fragment was expected. A rejected
  fetch (no network) or a 5xx is *not* signed out: it still shows the "Cannot reach the broker" note and
  polling continues. On signed out, a banner "Your session expired. Sign in again." with a **Sign in
  again** button appears at the top (sticky); the button runs `location.assign('/')`, which starts the SSO
  redirect. While signed out the poll, heartbeat and audit beacon stop sending anything.
- **Notification tap and return.** A notification click focuses the open dashboard tab and asks it to poll. If
  the tab is signed out, or that poll finds it is, the page reloads at once (no one-a-minute limit: the human
  asked to see the request) so the SSO login runs. Returning to a tab that is already signed out does the same
  under the automatic-recovery limits below.
- **Reload button.** In standalone mode (`navigator.standalone` or `display-mode: standalone`) the header
  shows a refresh button that reloads the page (after a form submission it goes to `/` instead, so a
  POST is never resubmitted). It is hidden in normal tabs.
- **Automatic recovery.** When the page returns to the foreground after more than 5 minutes hidden, it
  makes one probe request. If that says signed out, the page reloads itself (which starts the SSO
  login), unless a dialog or an open `details` menu or confirm step is on screen, the page came from
  a POST, or it already auto-reloaded within the last 60 seconds (kept in `sessionStorage`; if that is
  unavailable it never auto-reloads). In those cases it shows the banner instead. If the identity
  provider is down, the page therefore reloads at most once a minute.
- Notification taps (`notificationclick`) only focus the open window, navigate it to `/`, or open `/`;
  the Approve and Deny buttons POST with `redirect: 'manual'` and, if that is refused, show "Could not
  approve - tap to review", which opens `/`. None of these paths depends on a fetch that the login redirect
  could break.

### Browser notifications

**Settings** has a **Notify me on this device** button. Click it once, allow
notifications in the browser, and a notification titled "Approval needed" (body:
the secret names, nothing else) appears when a request arrives while the dashboard
is open in a background tab or window; clicking it brings the page forward. The choice is
remembered per browser. This works only while the page is open somewhere: it is
a fallback and a convenience, not a replacement for a push transport. Nothing
leaves the page, no third-party service is involved, and the notification never
contains a URL, request body or value. On iOS the site must be installed to the
home screen as a web app before the browser will allow notifications.

If nothing appears, use **Send a test notification** and read the line under the
buttons. The usual cause is the operating system, not the page: the browser
needs its own permission in the OS notification settings (macOS: System
Settings > Notifications > the browser), and Focus or Do Not Disturb modes hide
notifications too.

### Web Push (notifications with the browser closed)

Add `{"type": "webpush"}` to `notify` and Settings gains **Notifications with the
browser closed** and **Devices receiving push** panels. Click **Enable on this device** once (the
browser asks permission, registers a small service worker and subscribes through
its vendor's push service); from then on a new request produces a notification
even with no tab open, and clicking it opens the dashboard. Remove a device from
the same panel; **Send a test push** checks the whole path.

- The message carries the title and the secret names only, encrypted for the
  browser (RFC 8291, authorised with a VAPID key, RFC 8292). It has no URL, no
  request body, no value and no approval nonce: the decision is still made on
  the dashboard, after SSO.
- Subscriptions (`webpush.json`) and the VAPID private key (`vapid.pem`) are
  kept next to the audit log, mode 0600, outside the vault. Override with
  `webpush.subscriptions_file` / `webpush.vapid_key_file`; `webpush.subject`
  (a `mailto:` or https URL) identifies the sender to the push service and
  defaults to `approve_base_url`.
- A subscription is a URL the broker will POST to, so only known push services
  are accepted (Chrome/Edge via FCM, Firefox, Safari, Windows); add others with
  `webpush.endpoint_hosts`.
- When a request settles (approved, denied, expired or failed, by any route:
  dashboard, a notification button, or the link page) the broker sends one more
  push to every subscribed device, `{type, tag, status, name}`: names only, no
  id, host, token or action. The service worker replaces the notification under
  the same tag with a brief silent one ("Approved: name") and closes it about a
  second later, so the buttons cannot be tapped after the fact. A request that
  was never pushed (held by presence, or not delivered) sends nothing. This is
  best effort and runs off the settle path: a device that is offline keeps the
  stale notification until it reconnects, and a failed or slow send never
  changes the request's outcome. It cannot be a silent push: browsers (iOS in
  particular) require every push to show a notification (`userVisibleOnly`) and
  may revoke a subscription that shows none, hence the show-then-close. Existing
  devices pick the new worker up automatically (version 8); Settings shows the
  running version.
- Approval prompts are sent with `Urgency: high` (RFC 8030), so the push service and the device
  deliver them at once even when saving battery; the "settled" notices above go out at
  `Urgency: normal`. That is all Web Push lets a site ask for: it has no time-sensitive or critical
  level, so **a Focus on the iPhone (Sleep, Work, Do Not Disturb, ...) hides approval prompts unless
  the broker's web app is allowed in that Focus**. In Settings > Focus > each Focus > Apps, add the
  Home Screen web app (it is listed under its own name, not Safari). The broker never holds the push
  on presence alone (see `notify_presence`), so an allowed web app is what makes the iPhone a
  reliable fallback.
- Each approval prompt carries a receipt code minted for that push and that device (`receipt` in the
  payload). The service worker posts it back (`POST /push/receipt`, below) when the push arrives and
  again once the notification is shown, **without cookies**. A device is watched only once one of its
  receipts has reached the broker without a cookie, which proves the sign-in proxy lets receipts through
  whatever the state of the device's session (see "Push receipts"); a receipt that carried a cookie
  confirms the push but does not arm the device. A watched device: when one of its approval prompts has no
  receipt 30 s after it was sent, the broker writes
  `push_unconfirmed` and sends that prompt once more, to that device only (not when the request has
  settled meanwhile, and never a test push). The device is then marked as not confirming since the first
  push it missed. The Requests page, Settings > Broker (**Approval prompt delivery**) and the device's
  row under **Devices receiving push** show "<browser> (<user>) has not confirmed pushes since <time>"
  until a receipt (even a late one, up to 15 minutes) clears it, which writes `push_confirmed`. After 3
  prompts in a row with no receipt the device is no longer watched (`push_watch_stopped`; it stays marked
  as not confirming, and its next cookie-less receipt arms it again), so a receipt path that closed later
  cannot make every prompt arrive twice. Devices on a worker from before receipts (version 15 and older)
  are never resent to. Receipts are in memory (a restart forgets the ones still outstanding), and a
  prompt's copy kept for the resend, with its action token, is dropped once it is checked or settles.
- A push service refusing a push is audited per subscription: `webpush_send_failed` (`subscription`,
  `status`, `error`: `refused` or `network`, `agent`, and the prompt's `tag`), or for 404/410
  `webpush_subscription_removed` (`subscription`, `status`, `agent`), and the subscription is dropped.
  Endpoints are never logged.
- Delivery is weaker than the Home Assistant transport: a push service accepting
  a message is not proof that you saw it. Keep another transport configured as a
  backup; with several, a request is delivered if any one succeeds.
- This is the one transport with a third-party dependency (`pywebpush`, pinned
  in `requirements.txt` and installed in the image).
- A push can only reach a browser that is running. With the browser fully quit
  the push service holds the message (until its TTL, 5 minutes) and delivers it
  when the browser next starts. For "nothing is running", keep a second transport
  such as the Home Assistant ticker configured alongside. To receive pushes with
  no window open, let the browser run in the background (Chrome: Settings >
  System > "Continue running background apps when Google Chrome is closed") and
  close the windows instead of quitting.
- Chrome only needs notifications allowed for the site and the browser (macOS:
  also System Settings > Notifications). The open-tab notification above stands
  down on a device that is subscribed, so you do not get two.

#### Approve / Deny buttons on the notification

The notification can carry **Deny** and **Approve** buttons (Chrome desktop and
Android), so a request is decided without opening the page. Tapping the body or
**Review** still opens the dashboard. Chrome shows at most `Notification.maxActions`
buttons (often 2): they are ordered Deny, Approve, Review, and the worker keeps
only as many as the browser allows. The visible text stays names-only.

```json
"webpush": {"actions": {"approve_max_risk": "high", "deny": true}}
```

(This block is the webpush override of the global `notify_actions` policy; see
Action policy above.)

- `approve_max_risk`: `none` | `low` | `medium` | `high` (default `high`, so every
  request gets Approve). A request gets Approve only when its risk level is at or
  below this; `none` removes Approve, `low` offers it only for low-risk requests.
  A request with no risk verdict counts as high.
- `deny` (default `true`): show the Deny button.
- An invalid value stops the broker at startup, naming the field.

The server picks the buttons per notification and lists them in the (encrypted)
payload: `{"title","body","tag","actions":["deny","approve"],"rid":"...","token":"..."}`.
`rid` and `token` are present only when at least one button is listed. The token
is random (128 bits), bound to that request id, single use; only its SHA-256 is
kept in memory, never logged or written to the audit log or history, and it dies
when the request is decided (by any channel), expires, or the broker restarts.

`POST /push/decide` (approval listener, same SSO identity and trusted-proxy checks
as every other POST there; the worker's fetch sends the SSO session cookie).
It requires `X-Requested-With: asb`, `Content-Type: application/json` and a
same-origin request; no CSRF form token, since the single-use token plays that
role. Body (max 2 KB): `{"rid": "...", "token": "...", "decision": "approve"|"deny"|"grant"}` (`grant`: the
notification's **Allow for N min** button; its kind and minutes are the ones the broker put on the notification)
(`rid` optional; without it the token alone selects the pending request).

| Status | Meaning |
| --- | --- |
| 200 `{"ok":true,"decision":...}` | decided |
| 403 | missing guard header / content type / cross-site, or wrong token |
| 404 | unknown request id |
| 410 | already decided, expired, or token already spent (no state change) |
| 400 / 413 | malformed body / body over 2 KB |

Responses never contain request details, URLs or values. The decision runs
through the same code as the dashboard `/decide` (same single-decision claim,
checks and audit events) with `channel: push` and the approver taken from the SSO
header. A notification never creates a standing approval. Audit:
`decided` and `approved`/`denied` carry `channel: "push"`; refused attempts log
`push_decide_refused`. The worker also reports `action_click` and `action_decide`
(`ok`, `note: "http 200"` / `"network"`, `err`) through `/push/event`. On success
it shows a brief "Approved: <names>" / "Denied: <names>" notification that closes
itself after about 4 seconds; on any failure (SSO redirect, 401/403/410, network)
it shows "Could not approve - tap to review", which opens the dashboard.

Security note: anyone who can tap the notification on an unlocked device that
holds the browser's SSO session can approve from it, without seeing the request
details. Use `approve_max_risk` to limit which requests offer Approve (or `none`),
and rely on the audit log: every push decision is recorded with the SSO user.

### Holding notifications while a page is open (`notify_presence`)

If you are looking at an approval page, or an approver app's banner is in front of you, a push
notification adds nothing. But presence is not proof that you saw the request: a Mac in a Focus
still reports you at the keyboard while it hides the banner, and then the phone was the only way
to reach you. So the broker holds a notification back only while a device has **confirmed it shows
that very request** and can be seen:

1. When a request is created and someone is present (a visible approval tab, or an approver app
   that is long-polling and whose user is at the computer), the configured transports wait up to
   `ack_s` seconds for a display ack.
2. A display ack comes from an approval page that lists the request's card while visible (its
   heartbeat carries `shown`), or from an approver app that posted the banner with `alert`
   `shown` or `breaks_focus` (see "Approver app API", Presence).
3. With such an ack the notification stays held while that device stays present, until
   `fallback_s` after the request was created; when only an approver app acked it, until
   `app_hold_s` instead (a page's ack outlasts that). Without one it is sent when `ack_s` ends, and at
   once when every present device has said it cannot alert (`silenced` or `unknown`), or when the
   device holding it says so.

```json
"notify_presence": {"enabled": true, "ttl_s": 25, "ack_s": 5, "app_hold_s": 20, "fallback_s": 60,
                    "transports": ["ticker", "telegram", "webpush", "apns"], "require_focus": false}
```

- `enabled` (default true). False restores the old behavior exactly: everything is
  sent at once, and the pages stop sending heartbeats. `POST /presence` still answers 204.
- `ttl_s` (10..120, default 25): a visible beat counts as presence for this long.
- `ack_s` (1..30, default 5): how long presence alone holds a notification while waiting for a
  display ack. The dashboard's cards refresh every 3 s, and an app acks as soon as its long poll
  wakes, so the default leaves room for both.
- `app_hold_s` (5..3600 or `null`, default 20): how long an approver app's display ack alone holds a
  notification, counted from when the request was created. An app's `breaks_focus` is inferred from its
  settings (see "Approver app API", Presence), so this errs toward sending. `null` means no cap beyond
  `fallback_s`.
- `fallback_s` (5..3600 or `null`, default 60): a held notification is sent this many seconds
  after the request was created if it is still waiting. `null` means never: pure suppression.
- `transports` (default all four): the transport `type`s to hold. Types not listed (and
  any other transport) are sent immediately as usual. `[]` holds nothing.
- `require_focus` (default false): the page also needs `document.hasFocus()` to count as
  present (a visible but unfocused window then does not hold notifications).

Heartbeat protocol: every approval page (any page with the shared chrome: Requests,
Policies, Settings, the approval link page) sends `POST /presence` on the approval listener
with `X-Requested-With: asb`, `Content-Type: application/json` and a body
`{"v": true|false, "tab": "<random id>", "shown": ["<request id>", ...]}` (`tab` and `shown` optional;
`shown` lists at most 20 pending request cards on the page, sent only with `v: true`, and is the page's
display ack; a `tab` starting `app-` is refused, those are the apps'). It sends `v: true` about every
10 s while the tab is visible (and focused, with `require_focus`), at once on
`visibilitychange`/`focus`/`blur`, and when the dashboard's cards change, and a final `v: false` when the tab becomes hidden or the
page is left (fetch `keepalive`; it never throws and never blocks the page). The answer is 204
(403 guard/identity, 413 over 2048 bytes, 400 bad body, 429 over 120 per minute per user).
It sits behind the same SSO identity and trusted-peer checks as the other approval POSTs, has no CSRF
form token, and is not on the client API port, so an agent cannot fake presence. The approver app's
`POST /v1/approver/presence` (see "Approver app API") is on the client port but needs the approver's OIDC
token, so an agent's client key cannot fake presence there either. The broker keeps
the last beat per user and tab in memory (bounded maps); the user is present when some tab's
last beat is visible and younger than `ttl_s`. Beats are not audited.

Rules:

- Every request is treated alike: SSH signing and high-risk requests are held too. The fallback
  keeps an unattended open tab from swallowing a request forever.
- Not held (sent at once) when the request would expire before `fallback_s` + 10 s
  (with `fallback_s: null` this check does not apply), or when nobody is present (an app that is
  not long-polling is nobody).
- The Notification is built once as usual (same action token, hash kept on the request), so
  an Approve/Deny button on a late-released notification works.
- A monitor thread (daemon, 1 s tick, never raises) releases a held notification when `ack_s`
  passes with no display ack, when the device that acked is no longer present (no visible beat
  within `ttl_s`, a hidden or inactive beat, or an app that stopped polling) and no other present
  device acked it, or at the fallback. One transport failing does not stop the others; if nothing was ever delivered and
  every released transport fails, the request fails with "could not notify" as it does today.
- A request decided, denied, expired or failed while held has its notification dropped, never sent
  late, and transports that never sent get no `resolved` call. After a release the normal
  `resolved` flow applies to the transports that did send.
- Held state is in memory: after a broker restart nothing is held (requests do not survive
  either).
- Sends are asynchronous, always: after the request is created and assessed, the create call returns
  without waiting for any transport (a small pool of daemon workers does the sends and the later
  releases), so its latency is the same whether anything was held, sent at once, or slow, and
  presence cannot be inferred from timing. If a send (with nothing held) fails on every
  transport, the request is marked `failed` ("could not notify", audited as today) a moment later,
  and the agent sees that on its next poll; a decision that arrives first wins. A request settled
  before its queued send starts is never sent; a send already in flight completes and `resolved` is
  called after it. `notified` is audited after at least one successful send.

Audit events (all hidden from the agent audit API), which together show the path each request took:
`notify_held` (`transports`, `ack_s`, `present`: `page`/`app`, `reason: awaiting_display_ack`, or
`display_ack` when a page had already acked it), `notify_display_ack` (`device`: `page` or the app's
label, `alert`, `outcome: holding|ignored|dropped`, where `dropped` is the holding device withdrawing its
ack, and for an ignored ack `why`: `silenced`, `unknown` or `not_present`), `notify_released` (`transports`,
`reason: no_display_ack|no_device_can_alert|presence_lapsed|app_hold|fallback`),
`notify_dropped` (`outcome`: how the request ended), and `notified` with `path`: `immediate`
(nothing held), `not_held` (the transports presence does not hold, while the others wait) or
`released` (with the release `reason`). They show in the history timeline of the
request. The agent sees nothing about presence: no field in results, status, discovery or the
audit API. Settings > Broker shows the configured behavior.

### Client-side diagnostics (`POST /push/event`)

The service worker and the dashboard page report their own steps (install,
push received, notification shown, click, focus/navigate/openWindow outcome,
close, page load, visibility) so a click that "does nothing" can be traced from
the audit log. The endpoint sits on the approval listener behind the same SSO
and trusted-proxy checks, and requires `X-Requested-With: asb` plus
`Content-Type: application/json` (a cross-site page cannot send that without
CORS, which is never granted). Bodies over 2 KB are refused; the answer is 204.

- `client_event`: `user`, `peer`, `client_ip`, `kind`, plus any of `v`, `tag`,
  `action`, `clients`, `client_paths` (up to 5 pathnames, query removed), `ok`,
  `err` (120 chars), `ms`, `state`, `visible`, `note` (80 chars), `queued`.
  Unknown fields are dropped. Notification titles/bodies and request details
  are never sent or logged. Beacons that fail (expired session, network) are
  queued in the worker (max 20) and sent with the next event.
  The Settings page sends `kind: sw_status` once per load and on Recheck:
  `v` is the running worker version, `state` is `current`, `stale`, `noreply`
  or `none`, and `note` is `expected vN` (the version `/sw.js` serves, also sent
  in the `X-SW-Version` response header). Settings > This browser shows the
  same comparison and an "Update worker now" button.
- `client_event_dropped`: more than 120 events per user per minute are
  discarded; one line is written when dropping starts (`dropped: 1`) and, if
  more were dropped, a final count (`final: true`) when the next window opens.

### Push receipts (`POST /push/receipt`)

The service worker's receipt for an approval prompt (see Web Push): `POST /push/receipt` with
`{"r": "<receipt code>", "k": "push"|"show"}` (`k` is informational: both confirm alike),
`X-Requested-With: asb`, `Content-Type: application/json` and a `Content-Length` of at most 256 bytes
(411 without one or when chunked, 413 over it), from a trusted peer with a same-origin `Origin`. The body
must arrive within 5 s or the connection is closed. It needs **no SSO identity** and never reads the
identity header: the receipt code (144 random bits, one per push and device, single use) is the
credential, and the answer is 204 whether or not the code was known, so it tells the caller nothing.
Known codes are checked first, so junk never crowds out a real receipt; a peer sending more than 240
unknown codes in a minute is audited once as `push_receipt_flood`, and its total for that minute when its
next unknown code arrives after the minute (a flood that simply stops gets no total line). `peer` is the
address the broker sees: without `approval_trusted_proxies` that is the proxy's (the outpost's), so every
source shares one count and the line cannot name the real one. Nothing is refused either way.
`GET /push/receipt` answers 405 before any identity check.

The approval listener also refuses (400, before any identity check) every request whose raw path is not in
canonical form: a `.` or `..` segment, `//`, a percent escape, or a character no route uses. So a proxy that
normalises a path before matching an exemption, then forwards the raw one, cannot turn a spelling it let
through into a request for another route. (Python's server already folds a leading `//`.)

The sign-in proxy must let exactly this path through without a sign-in, because the worker sends receipts
without cookies. Until it does, receipts never arrive, no device is watched, and nothing is resent: the
same as before receipts.

**Authentik proxy outpost** (the usual setup: the outpost sits in front of the approval site in proxy
mode). In the admin interface, Applications > Providers > the approval site's proxy provider > Edit >
Advanced protocol settings > **Unauthenticated Paths**, add one line:

```text
^/push/receipt$
```

In proxy mode this is matched against the request path, case-sensitively; anchor it at both ends. It cannot
limit the method or the body size, which is why the broker does both (POST only, 256 bytes, 5 s) and never
looks at an identity on this path. Do this for each proxy provider in front of the approval site (each
hostname). In domain-level forward-auth mode the regex is matched against the full URL instead
(`^https://broker\.example\.com/push/receipt$`).

**Caddy with `forward_auth`.** Caddy sorts `forward_auth` ahead of `handle` whatever the order in the file,
so the protected part must be in its own fallback `handle`. Its `path` matcher is case-insensitive and
matches a decoded, cleaned path, so match the raw request target exactly instead:

```caddyfile
broker.example.com {
    @receipt `{method} == "POST" && {uri} == "/push/receipt"`
    handle @receipt {
        request_body {
            max_size 256
        }
        request_header -X-authentik-*        # a client never supplies the identity
        reverse_proxy 127.0.0.1:8801
    }
    handle {
        forward_auth authentik-outpost:9000 {
            uri /outpost.goauthentik.io/auth/caddy
            copy_headers X-authentik-username X-authentik-groups X-authentik-email
            trusted_proxies private_ranges
        }
        reverse_proxy 127.0.0.1:8801
    }
}
```

If the broker uses `approval_proxy_secret_file`, the receipt route's `reverse_proxy` needs the secret too
(`header_up X-ASB-Proxy-Secret {$ASB_PROXY_SECRET}`, as in the fallback route), or receipts get 403.

- `push_unconfirmed`: `subscription`, `tag`, `id` (the request, if any), `attempt` (1 or 2), `after_s`
  (30), `resent`.
- `push_confirmed`: `subscription`, `unconfirmed_since`, `tag`: a device that had stopped confirming
  confirmed again.
- `push_watch_stopped`: `subscription`, `missed_in_row`: a device stopped being watched.
- `push_receipt_flood`: `peer`, `limit_per_min`, `unknown`, and `final` on the minute's total (written late,
  see above).

### Times: the viewer's own zone (`display_timezone`)

Every time the approval site shows (the history list and request details, Settings, Policies, Clients, plan cards,
certificate expiry) is sent as `<time datetime="...Z">` with the UTC instant, and the page formats it in the
browser's own time zone and locale (for example `Dec 17, 2:05 PM`; hover for the full time and zone). Relative
times ("3m ago", "in 12 min") stay relative. Without JavaScript the text is UTC and says so (`2026-12-17 22:05 UTC`).
Notification text has no browser to format it: the YOLO mode push says its end time in `display_timezone` (an IANA
name, default `America/Los_Angeles`; an unknown name stops the broker at startup). The audit log, the history and
audit APIs and every JSON response stay UTC ISO 8601.

```json
"display_timezone": "America/New_York"
```

## Request history

The Requests tab (`/`) shows pending cards on top and, below them, the recent
requests as one list: secret, what was asked (method and URL without its query
string, the store operation, or "env"), an outcome pill (**approved**,
**auto-approved** (policy), **denied**, **expired**, **failed**) and the time.
**Search and filter all history** expands that same list in place: a search
box (secret, URL, source, summary, approver, id), outcome / secret / mode
filters, and **Show more** (25 at a time, up to 500). Filters and paging are
fetched as fragments, so the page neither reloads nor changes layout; the
state is kept in the URL (`/?view=all&q=...`), and the live poll refreshes the
list with it. `/history` redirects to `/?view=all`.

Each row is a button. Selecting it (click, Enter or Space) opens a modal
pop-over (a bottom sheet on small screens; Escape, the backdrop or **Close** dismisses
it and focus returns to the row) loaded from `GET /request/<id>?fragment=1`
(same SSO gate and identity check as the other pages). It shows the request id,
secrets, mode, the request as recorded (URL without query, the env command
line, the store or ssh description), source and peer (client-supplied),
the unverified summary, risk level with the model verdict and reasons, the
outcome, who decided and through which channel (dashboard, push, ha, link,
policy), the approver, timestamps and durations (requested, decided, released,
delivered), upstream HTTP status and response size, and a timeline of every
audit event for that request id with its recorded fields. Only a fixed list
of audit fields is shown; urls, bodies and anything unlisted are not. A
collapsed **Request details** section adds the headers and body kept in the separate
request-details store (below). A pending
request has no detail (409; it has a card), an unknown or malformed id is 404,
and the nonce and action tokens are never shown. All text is HTML-escaped on
the server.

It is derived from the audit log, which stays the only record: events sharing a
request id are folded into one row (and one event list), incrementally, with at
most the most recent 5000 requests kept in memory; a detail view reads that
index, not the file. The log is read one line at a time, never whole, and the
first read after a start covers only its newest 64 MB (a request whose
`requested` event is older is not listed). No values, header values or bodies are ever shown (the log
does not contain them). "(not collected)" in the pop-over marks an approval
whose result the client never fetched.

## Request details: headers and body

Every pending `http` request card (dashboard and `/a/<nonce>` page) has a
collapsed **Request details** section: the headers, one `name: value` per line, and
the body in a monospace block with its size. It is closed by default; the live poll
keeps a section you opened open when it redraws the card (open ones are noted by
request id before the markup is replaced, and restored after), and with scripting
off it is a plain `<details>`. It is built from the request spec that will be
executed, so what is shown is what is sent; `{{VAR}}` placeholders are shown as typed,
never substituted. Omitted when the request has no headers and no body. `store`,
`ssh_sign` and `env` requests keep their own descriptions (env shows its scripts).

- **Body.** Shown as text only when it is valid UTF-8 and the content type is text-like
  (JSON, XML, form data, plain text, GraphQL, and so on; with no content type, when it
  contains no control characters). Cut at `request_details.max_body_bytes` (default
  2048) with a "truncated, N bytes total" note. JSON that parses (and is at most 64 KB)
  is pretty-printed for the view only, labelled "formatted for display", with a nested
  **Show as sent** toggle holding the original text; the bytes sent are unchanged. If the
  JSON has duplicate keys at any depth, or numbers that would not round-trip exactly
  (precision loss, overflow, integers beyond 2^53, NaN/Infinity), it is NOT formatted: the
  raw text is shown with a warning ("This JSON has duplicate keys or numbers that would
  change when formatted, so it is shown exactly as sent.") naming what was found. Input
  that does not parse or nests too deeply is shown raw. The retained copy follows the same
  logic. Binary or non-text content shows only the content type and length.
  Obvious secret-looking literals in the text are removed with the script scrubber
  (`scripts.scrub`); if it fails or withholds, the body shows
  `[body withheld: could not be scrubbed safely]`.
- **Headers.** At most 40 are shown and each value at most 500 characters, with a note
  when something was cut. Control characters are replaced.
- **Masking.** The value of a credential-like header is shown only when it consists of
  `{{VAR}}` placeholders (optionally behind a scheme such as `Bearer`, joined by
  `:` `;` `,`); anything else, i.e. a literal credential pasted by the agent, is
  replaced by `[masked]`. Credential-like means `Authorization`, `Proxy-Authorization`,
  `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Api-Secret`, `X-Auth-Token`, `X-Access-Token`,
  or any header whose name contains `token`, `secret`, `key`, `password`, `auth` or
  `credential` (case-insensitive). Masking happens before display and before storage;
  there is no reveal. Other headers are shown in full. The URL display is unchanged.
- **Escaping.** All of it is server-escaped text in `<pre>`; the CSP is unchanged and a
  body is never rendered as HTML.

**History.** The pop-over shows the same section for a finished request, from a separate
small store, never the audit log (which stays free of headers and bodies):
`request_details.db` (SQLite, mode 0600, `secure_delete`) next to the audit log, keyed by
request id with `created_at` and `expires_at`. It is written when the request is created,
from the masked view: headers and a text body (cut at `max_body_bytes`); a binary or
non-text body keeps only its content type and length. For env requests with scripts it
keeps the already-scrubbed script text, up to `max_script_bytes` per script, so the
pop-over shows the same **Script contents** section as the card. Retention is
`retention_days` (default 7): a sweep at startup and then hourly (daemon thread) removes
expired entries, and an expired entry is never shown ("Details are kept for 7 days and
have expired."; the normal audit record stays). A total size cap `max_store_mb` evicts the
oldest entries first. A missing or corrupt file just means "not available" in the pop-over
and an audit warning `request_details_store_error` (operation and exception class only); a
file SQLite cannot read is set aside as `request_details.db.corrupt` and a fresh one started.

```json
"request_details": {"enabled": true, "retention_days": 7, "max_body_bytes": 2048,
                    "max_script_bytes": 4096, "max_store_mb": 20}
```

Validated at startup naming the field: `retention_days` 1-90, `max_body_bytes` 0-65536,
`max_script_bytes` 0-32768, `max_store_mb` 1-1024, `enabled` boolean, no unknown keys.
`enabled: false` shows and stores nothing. With no `audit_log` configured nothing is
retained (the cards still show the section).

**Never in:** notifications (push, Telegram, ticker, Home Assistant), the audit log,
`GET /v1/audit`, discovery, `/v1/status`, request results. The store is read only by the
approver pages (the SSO listener), never by an agent-facing endpoint; the
`request_details_store_error` event is hidden from the audit API.

## Approving by configuration rule: `auto_approve`

Some jobs have to run with nobody there to approve (an agent that reaches another machine overnight, a
report that calls an API every hour). `auto_approve` is a list of rules in the broker's own configuration, written
by whoever runs the broker, that approve exactly the requests they describe:

    "auto_approve": [
      {"name": "reach openclaw", "mode": "ssh_sign", "secret": "agent-ssh",
       "host": "openclaw-linux.lan", "account": "ryan", "clients": ["c-1a2b3c4d"]},
      {"name": "read komodo", "mode": "http", "secret": "komodo",
       "host": "komodo.local.dibbleapps.com", "methods": ["POST"], "path_prefix": "/read"},
      {"name": "nightly report", "mode": "env", "secret": "reports",
       "argv": ["python3", "report.py"], "clients": ["c-5e6f7a8b"]}
    ]

A request that matches a rule is released at once, at any risk level and whatever the secret's `approval`
setting says: the rule is the approval. It is audited as an ordinary approval (`via: policy`) with
`decision_source: config_rule` and the rule's `rule_name`, preceded by an `auto_rule_used` event, and the request
history says "configuration rule "name" (auto-approved)". The agent sees a plain approval; rule names and the
`auto_rule_used` event are hidden from the agent audit API. The rules are read when the broker starts: change them
in the configuration and redeploy, or, for a rule on one credential, add it on that credential's Policies page (below).

Fields (a field a mode does not take is an error, and so is any mistake: the broker refuses to start rather than
guess, and the message names the field, such as `auto_approve[2].host`):

| Field | Modes | Meaning |
|---|---|---|
| `name` | all | Required, unique. What the audit log and the history show. |
| `mode` | all | `ssh_sign`, `http`, `env`, `exec` ([Remote commands](#remote-commands-request-mode-exec)), `http_session` or `ws_session` (the last two: [Auto-approving sessions](#auto-approving-sessions-http_session-and-ws_session)). |
| `secret` or `secrets` | all | The credential name(s) the rule covers. A request that names several credentials (`asb a,b -- cmd`, or two placeholders in one call) is matched only by a rule that lists **all** of them; a rule for one of them does not cover the pair. A rule listing `[a, b]` also covers a request for just `a`. |
| `clients` | all | Optional list of client **ids** (`c-1a2b3c4d`, shown in the Clients tab). Ids only: a name can be reused by another client, an id cannot. Leave it out for any enrolled client. |
| `host` / `host_fp` | ssh_sign | Exactly one. The server: a name the key's `ssh_hosts.known_hosts` gives the server's **verified** host key, or the `SHA256:` fingerprint itself. |
| `account` | ssh_sign | Required. The login name. |
| `host` | http | Required. The exact host name (no scheme or port). |
| `scheme` | http | `https` (the default) or `http`. A request to the other scheme never matches. |
| `methods` | http | Upper-case methods, default `["GET", "HEAD"]`. |
| `path_prefix` | http | Default `/`. Matches that path and what is below it (`/v1` matches `/v1/x`, not `/v10`). Compared on the raw path: a path with any `%` escape, `;`, backslash or `.`/`..` segment never matches. A request with a method-override header (`X-HTTP-Method-Override` and friends) or a `_method=` parameter, or a GET/HEAD with a body, never matches either; the same goes for the path-rewrite headers (`X-Original-URL`, `X-Rewrite-URL`, ...) and a query or body parameter (or JSON key) named `method`, `_method`, `x.method`, `x[method]`, `http_method`, `method_override` or `http_verb` (frameworks read these as the HTTP method; only the name counts, so `payment_method=card` or a value containing the word is fine), and a multipart body. A query or body that needs more than one decoding pass, uses JSON or unicode escapes, or is not plain ASCII, and any `Content-Encoding`/`Transfer-Encoding` header, also never match (the broker cannot show it is free of an override). These are best-effort: no list of tricks is complete, so keep an http rule to the narrowest host, methods and path the job needs (reads where you can). |
| `argv` | env | The exact command as a list of words. A script whose text the broker could not read never matches. |
| `script_sha256` | env | Optional: one SHA-256 (64 hex digits, as the card shows it or `sha256sum FILE` prints it) or a list of up to 10. The rule then matches only when **every** script file the command runs was sent whole and its text hashes, as the broker checks it, to one of these. See [Pinning a script](#pinning-a-script-script_sha256). |
| `host`, `port`, `account`, `argv` | exec | The server (a name from the key's `ssh_hosts.allowed_hosts`), its port (default 22), the login name, and the words every matching command starts with. `secret` only (not `secrets`). A command rule matches only a plain command (never a script or shell syntax). See [Remote commands](#remote-commands-request-mode-exec). |
| `script_sha256`, `interpreter` | exec | Instead of `argv` (exactly one of the two): the rule matches only an `asb exec --script` whose exact text has one of these SHA-256s (as the card shows it), run by `interpreter` (`sh`, the default, or `bash`). Never a command. |

What a rule will not do:

- **Human-only modes.** Root commands (`sudo`), credential requests, guidance proposals, plans, `session_close` and
  credential stores are decided by a person by design (or, for `session_close`, are not approvals at all); a rule
  with one of those modes is refused at load. A session open request can be approved by a rule only through the
  two session modes below, never by `mode: session`.
- **Match loosely.** There is no "any host" or "any command". An SSH rule needs an account and one server; an SSH
  server is matched on what the broker verified (the host key behind the session), never on a destination the
  client merely claimed, and not at all for forwarded or unverified connections.
- **Override a client set to never auto-approve**, or anything that is refused before a request exists
  (`ssh_hosts`, the vault item's allowed hosts, the destination guard).

A rule is stronger than `approval: allow` because it ignores the risk ceiling, so keep each one as narrow as the
job needs.

### Pinning a script: `script_sha256`

An `env` rule's `argv` says which command runs, not what the script it runs contains: `["sh", "deploy.sh"]` would
approve whatever `deploy.sh` holds tomorrow. `script_sha256` pins the text:

    {"name": "nightly report", "mode": "env", "secret": "reports", "argv": ["sh", "/srv/report.sh"],
     "script_sha256": "<the 64 hex digits the card shows>"},
    {"name": "disk check", "mode": "exec", "secret": "agent-ssh", "host": "nas.example.com", "account": "ryan",
     "script_sha256": "<the 64 hex digits the card shows>", "interpreter": "sh"}

- **env.** The client sends each script's text with the SHA-256 of the file's bytes. The broker hashes the text it
  received itself and calls the entry verified only when it was not cut off (32 KB) and its UTF-8 bytes have the
  reported size and that hash (`scripts.hash_verified`; a file that is not valid UTF-8 is never verified). The rule
  matches only when the command runs at least one script file and **every** entry for **every** script file it runs is
  verified with a pinned hash; code on standard input, an inline `-c` with no script file, a second entry for the same
  path with other text, or a script with no entry never match. The client re-hashes the files just before running them
  and exits 6 if one changed (as for any env approval). When it reported a script, the client also unsets the
  variables that make an interpreter or the loader run code the file does not contain (`BASH_ENV`, `ENV`,
  `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONINSPECT`, `PYTHONUSERBASE`, `NODE_OPTIONS`, `NODE_PATH`,
  `PERL5OPT`, `PERL5LIB`, `PERLLIB`, `RUBYOPT`, `RUBYLIB`, `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`,
  `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`) and says so on stderr. Files the script sources or imports (a sibling
  module, a `source`d file) are **not** pinned, and there is a moment between the re-hash and the interpreter opening
  the file.
- **exec.** The hash is of exactly the bytes the broker will send to `<interpreter> -s` (computed by the broker, shown
  on the card). A one-character edit, a trailing newline, another interpreter, another host, port or account, or a
  command instead of a script: no match.
- **What it trusts.** For exec, nothing from the client: the broker sends the text it hashed. For env, the client still
  decides what it runs (as for every env request): a modified client could send the pinned text and run another file.
  The pin stops an honest agent from running an edited script unattended, not a hostile client; keep env rules to
  clients you trust and narrow `clients` to them.
- **Updating a script** means a new hash. List the old and new hash while you roll it out (up to 10), then drop the old one.

### Rules on a credential's Policies page

The same rules can be added, listed and revoked on a credential's **Policies** page
(`/credentials/NAME?tab=policies`), under "Auto-approve rules", with no
restart and no redeploy. They differ from configuration rules in four ways:

- **They belong to one credential.** A rule is stored in that credential's `broker` metadata (vault field
  `auto_rules`), so it survives restarts, redeploys and vault rebuilds, and applies only to requests that name
  that credential alone. A request naming two credentials is matched only by a configuration rule listing both.
  Only `http`, `env`, `http_session` and `ws_session` rules can be stored; SSH signing keeps its own section ("SSH host rules"), and an
  `auto_rules` field on an SSH key makes the credential invalid.
- **They are validated and matched by the same code as configuration rules** (`autorules.py`), so the form and the
  matcher cannot disagree. A stored rule that is malformed makes that one credential invalid and the message names
  the field (`auto_rules[1].host`); the rest of the catalog loads.
- **They carry who, when and an optional expiry.** A stored rule is

      {"id": "3fa9c1d2", "name": "orca newsletter", "mode": "http", "host": "openrouter.ai",
       "methods": ["GET", "POST"], "path_prefix": "/api/v1", "clients": ["c-1a2b3c4d"],
       "by": "ryan", "at": "2026-11-18T16:00:00Z", "expires_at": null}

  (`env` rules have `argv`, and optionally `script_sha256`, instead of `host`, `methods` and `path_prefix`; an
  `exec` rule has `argv` or `script_sha256` with `interpreter`; `scheme` appears only when it is not `https`.) At most 50 per credential, names unique within a credential. An expired rule never matches, even before
  it is dropped; it is dropped by a 60 s sweep (until then it is just ignored) and audited once. If the vault write that drops it
  fails, the rule stays stored but still never matches, and `auto_rule_change_failed` is audited once.
- **"Any client" means any enrolled client**, exactly as for configuration rules
  (an empty `clients`). The form offers enrolled clients only. A rule pinned to a client that is later revoked
  simply stops matching; the table shows the client as "(revoked)" until the rule is revoked or expires.

**The form** (`POST /policies/auto_rules/add`, fields `secret`, `name`, `mode` (`http`, `env`, `http_session` or
`ws_session`), `host`, `scheme`, `methods` (repeated), `path_prefix`, `argv` (one word per line), `script_sha256`
(env and exec; for exec instead of `argv`) and `interpreter` (exec, `sh` or `bash`), for an HTTP session
`shosts` (one `host[:port]` per line) and `smethods` (repeated), for a WebSocket session `whost`, `wscheme`, `wport`,
`wpath`, `wquery`, `max_frames` and `wallow` (optional, one message type per line: the rule's `allow_send`), for both sessions `ttl_min` (minutes) and, for HTTP, `max_calls`, then `client`
(`*` or a client id), `expires` (`never`, `30` or `90`), `confirm`) needs the confirmation tick: matching requests are
then released with no approval, at any risk level and whatever the credential's `approval` says (for a session kind the
tick says that a matching session opens with no approval and keeps running, unattended, until its time or call limit).
The offered values are narrow: GET and HEAD, 15 minutes, 100 calls or 500 frames, `wss`, no query string, and no host
(a blank host, cap or path is refused, never defaulted). A session rule must name hosts the credential allows
(otherwise it could never match, and the form refuses it as `invalid`). A blank scheme means `https` and a blank
path prefix means `/`. `POST /policies/auto_rules/revoke` takes `secret` and `rule`. Both are guarded like the SSH
rule forms (SSO identity, trusted peer, CSRF token, same-origin check) and are not reachable with an agent key.
Whoever can use the approval site or edit the vault collection can add one: the same trust level as `approval`.
Configuration rules appear in the same table, read-only and marked "config", beside the credential they cover. Every non-SSH credential has a card, including one with no allowed hosts (an env-only credential can still get an `env` rule). The Credentials editor's advanced JSON box can also carry an `auto_rules` list; a save that adds or changes a rule there needs the same "this widens access" confirmation tick as turning on `approval: allow`. Use counts are pruned of vanished rules after each successful catalog refresh, and a refresh whose vault read overlapped an add, revoke or expiry is read again, so a revoked rule cannot come back from a stale snapshot. If the writes overlap the read three times running, the refresh keeps the catalog already in memory and audits `catalog_refresh_deferred` (hidden from the agent audit API); the next refresh tries again.

**Refusals** are one of a closed set of reasons, audited as `auto_rule_refused` with `reason`: `invalid` (the page
names the field, never the value), `not_confirmed`, `duplicate_name`, `cap`, `backend` (the vault backend cannot
write metadata). A failed vault write is `auto_rule_change_failed` with an `error_class`, and nothing becomes
active. Nothing typed into the form is echoed into a message, event or log line.

**Audit** (all hidden from the agent audit API):

| Event | Fields |
| --- | --- |
| `auto_rule_created` | `credential`, `rule_id`, `rule_name`, `rule_mode`, `rule_client`, `rule_host` (http only), `expires_at`, `created_by`, `channel` (`policies`), `approver_peer`, `approver_ip` |
| `auto_rule_revoked` | `credential`, `rule_id`, `rule_name`, `created_by`, `revoked_by`, `user`, `peer`, `client_ip`, `channel` |
| `auto_rule_expired` | `credential`, `rule_id`, `rule_name`, `expires_at`, `created_by` |
| `auto_rule_refused` | `reason`, `credential`, `user`, `peer`, `client_ip`, `channel` |
| `auto_rule_change_failed` | `op` (`create`, `revoke`, `expire`), `credential`, `error_class`; `rule_id` for `revoke` and `expire`; `user`, `peer`, `client_ip` for `create` and `revoke` (`channel` too for `create`; from a proposal also `proposal` and `attempts`) |
| `auto_rule_change_retry` | a proposal's rule write hit a transient vault error and will be retried: `op` (`create`), `credential`, `error_class`, `attempt`, `delay_s`, `proposal` |
| `auto_rule_used` | the request `id`, `source` (`config` or `ui`), `rule_name`, and for a stored rule `rule_id` |
| `auto_rules_state_corrupt`, `auto_rules_state_write_failed` | `warning`, `error` (as for the SSH rule counters) |

The approval of a stored rule is an ordinary `approved` event with `via: policy`, `decision_source: ui_rule` and the
rule's `rule_name` (it carries no `rule_id`, which the history page reads as a standing SSH rule); the request
history says `Policies rule "name" (auto-approved)`. Last-used time and use counts are kept in
`auto_rules_state.json` beside the audit log, not in the vault, and are pruned of rules that no longer exist.


### Auto-approving sessions: `http_session` and `ws_session`

A session open request (`asb session open`, `asb ws`) can be approved by a rule too, config or stored on the credential
(code: `secret_broker/sessionrules.py`). A session is a window of many calls, so the rule does not name one request, it
**bounds the window**, and a request matches only when its whole manifest lies inside it. Nothing about a session
changes once it is open: the same masking, header allowlists, scope checks, caps, revoke on the Clients tab.

    {"name": "unifi reads", "mode": "http_session", "secret": "unifi", "hosts": ["unifi.example.com:443"],
     "methods": ["GET", "HEAD"], "max_ttl_s": 600, "max_calls": 50, "clients": ["c-1a2b3c4d"]},
    {"name": "ha stream", "mode": "ws_session", "secret": "ha", "host": "ha.example.com", "scheme": "wss",
     "port": 443, "path_prefix": "/api/websocket", "max_ttl_s": 900, "max_frames": 500}

| Field | Modes | Meaning |
|---|---|---|
| `hosts` | http_session | Required, 1 to 5 entries, each `host` or `host:port` exactly as a session manifest writes them: a bare host means ports 80 **and** 443 (plain http included), `host:443` means exactly port 443 on any scheme (the session's scope check compares host and port, never the scheme of each call, so an explicit port does not by itself keep calls on https; this is how human-approved sessions behave too). |
| `methods` | http_session | Upper-case methods, default `["GET", "HEAD"]`. |
| `host`, `scheme`, `port` | ws_session | The one server: `wss` (default) or `ws`, port 443 or 80 by scheme unless given. |
| `path_prefix` | ws_session | Required (`/` for any path). The manifest's path must be plain (no `%` escape, `;`, backslash or dot segment) and at or below it. A http session manifest carries no path, so an `http_session` rule has no `path_prefix` (it could not be verified); path-bounded unattended work is what plans are for. |
| `allow_query` | ws_session | Default `false`: a manifest whose url has a query string does not match. |
| `max_ttl_s`, `max_calls` / `max_frames` | both | **Required**, never defaulted: 30 to 86400 seconds; 1 to 10000 calls (HTTP) or 1 to 100000 frames (WebSocket). |
| `allow_send` | ws_session | Optional list of message types (up to 50). The rule then matches only while the credential's own `ws.allow_send` is set and lies inside this list, so the rule approves only sessions that send nothing else without asking (any other type is held for a human). Widen or remove the credential's list and the rule stops matching, so the next session asks a human once (removing the list also ends open sessions; added types apply to open sessions at once). This is what makes a `ws_session` rule reasonable for a credential like Home Assistant: pair it with a read-only allow list (see [WebSocket sessions](#websocket-sessions-the-broker-holds-the-connection)). |

**Matching is a subset test, in one function** (`sessionrules.within`; the config parser, the stored-rule parser and the
Policies form share the one parser). The request matches only if every host and port it asks for, every method, and for
WebSocket the scheme, host, port, path and query are inside the rule; one thing outside means no match, and the request
waits for a human exactly as before. A manifest the matcher cannot read, a rule for another credential or another
mode, an unlisted client, an expired stored rule, a client set to never auto-approve: no match.
The claim runs **after** the request-time refusals (the credential's allowed hosts and ports, the destination guard, the
internal key, per-client session caps), so a rule never opens a host those would have refused.

**The caps win.** The session gets the lower of what it asked for and what the rule allows (`ttl = min(request,
max_ttl_s)`, the same for calls or frames), so a rule cannot yield an unbounded session. Like the other rules it
ignores the risk ceiling and the credential's `approval`.

**Audit.** The approval is a plain `approved` with `via: policy`, `decision_source: config_rule` or `ui_rule` and the
rule's `rule_name`, preceded by `auto_rule_used` carrying the effective `ttl_s`, `max_calls` and whether the rule
`shortened` the request; the usual `session_opened` / `ws_session_opened` follow with the final limits. No new event
names: the agent audit API still hides `auto_rule_used` and shows no rule name. The history says "Policies rule "name"
(auto-approved)" or "configuration rule". `auto_rule_created` for a session rule carries `rule_hosts`,
`rule_max_ttl_s` and `rule_max_calls`.

### Always on a session card

(No card or app offers this since 2026-12-30: a session card's **Always** is now an Always grant, see Standing
approvals. Rules made before keep working, and an older page's `approve_always` post on a session card still makes
one as described here.) The approval page's session card (HTTP and WebSocket) and the approver app offered **Always**.
It approves the session and stores a stored session rule on the credential, exactly as the Policies form would,
bounded by that card
(code: `SessionsMixin._session_always_create` in `secret_broker/sessions.py`):

- **HTTP:** the manifest's hosts as written and its methods. **WebSocket:** its scheme, host and port, the url's path as
  `path_prefix` (so a path below it matches too; the card says "and any path below it"), and `allow_query` only when the
  url had a query string (then any query matches; the card says so).
- **Caps:** the session's final limits: what the approver shortened them to on the card, else what the agent asked for.
- **Client:** the requesting client only. **No expiry.** Name `Always: NAME session` (or `… WebSocket session`), with
  ` (2)` … ` (9)` appended when the name is taken on the credential.
- **Already covered:** when a rule already gives this manifest the same limits, nothing is stored (`exists`).
- **Not offered** (the card says why): an internal credential, a client
  set to never auto-approve, a backend that cannot store rules, a credential at the rule cap, or a manifest a rule cannot
  describe exactly: one the session-rule matcher would not match itself (a WebSocket path with a `.` or `..` segment,
  a `%` escape, `;` or a backslash, or a query that is not plain).
- **Notifications** (push, Home Assistant, Telegram) never offer it: they create no Always of any kind.
- **The session is approved whatever happens to the rule**; the outcome is shown on the result page and audited
  (`auto_rule_created` with the approver, the `channel` (`dashboard`, `link` or `app`) and the rule's hosts and caps,
  or `policy_change_refused`).

A session is high by code, so this Always is always made from a high request. A session rule ignores the risk rating by
design: it bounds the window instead (hosts, methods or path, time and calls). (A single-call Always can be chosen on a
high request too; it records the level, see "Risk ceilings".) Revoke it
on the credential's Policies page like any stored rule.

**What this does not cover.** The rule does not pin the credential's WebSocket sign-in or blocked message types: those
are the operator's settings on the credential and apply to every session however it was approved. It pins the allowed
message types only when it has `allow_send` (a message of another type is then held for a human, never sent by the
rule); without it, the rule matches whatever the credential allows. There is no rate
limit beyond the existing per-client caps on open and pending sessions, so a rule lets an agent open a fresh session
when the last one ends; revoke the rule (or give it an expiry) to stop that, and revoke open sessions on the Clients
tab. `session_close` is not an approval: the owning client can always close its own session, which only shortens a window.

## The credential page: Settings and Policies

Every credential has a page at `/credentials/NAME` with two tabs, linked from every place a credential's name is
shown (request cards, history details, the Clients tab, the Policies tab, plans):

- **Settings** (`/credentials/NAME`) is the editor: allowed hosts, TLS, approval, WebSocket, values, the advanced
  JSON box, rename and delete. TLS, Approval and WebSocket are collapsed to a one-line summary ("verify the
  certificate", "pinned: 2 fingerprints", "not verified"; "ask on my phone for each use", "allowed without
  asking", ", plans allowed"; "off", "Home Assistant", "custom") that opens to change them. Collapsing is
  presentation only: the controls stay in the form (a closed section still submits), so saving, the review
  step, the widening confirmation and the "Unsaved changes" flag are unchanged, the summary follows what you
  edit, and a section whose settings differ from the stored ones (a refused save, a fetched fingerprint) is
  shown open. A strip at the top says how many standing approvals and auto-approve rules the
  credential has and whether risk guidance is set, with a link to the Policies tab. The Credentials list shows
  the same count per credential.
- **Policies** (`/credentials/NAME?tab=policies`) holds everything that belongs to this credential alone, one
  independent form per section (own CSRF field, hidden field naming the credential, never inside the Settings form):
  **Standing approvals** (timed and Always, with Revoke; the legacy `approval: allow` is a read-only line),
  **Auto-approve rules** (not for SSH keys), **Risk guidance** (with a **Suggest guidance** button: a model drafts
  it into the box, unsaved; see Suggest guidance below), and for SSH keys **SSH host policy** and
  **SSH host rules**. An SSH key's page also lists, read-only, any config `auto_approve` rule that names it. The tab
  label shows the number of standing approvals plus auto-approve rules plus SSH host rules (guidance is not counted).
  A refused or saved form answers with this page (same notes, same status codes: 400 for a refusal, 500 for a
  failed write).

The **Policies** tab (`/policies`) lists only what does not fit on one credential's page: timed approvals that cover
two or more credentials, config `auto_approve` rules that name two or more, and either kind when a name no longer
exists in the catalog (marked "names a credential that no longer exists", not linked, still revocable). A pair
config rule is also shown, marked "covers several credentials", on each credential it names. `POST /grants/revoke`
takes an optional hidden `back`: a credential name that exists returns to that credential's Policies page;
`policies`, nothing, or anything else returns to the Policies tab (the value is never echoed). Plans stay on the
Clients tab.

A name links only when the credential exists in the catalog at the time the page is rendered (`credlinks`); anything
else is plain text. Names inside a policy (standing approvals, rules, plans) link to the Policies page; elsewhere to
Settings. Left as plain text on purpose: history rows (each is one button that opens the pop-over, whose title is
linked), the detail timeline's raw audit fields, tooltips and `<option>` text, and the value-entry form's legend.

## Standing approvals (timed and Always)

A **standing approval** lets later requests through without a tap. Since 2026-12-30 (see
`docs/proposals/approval-options-inventory.md`) there are **two kinds**, each made for N minutes (a **timed grant**,
at most 60) or **Always** (no expiry, until revoked):

| Kind | `kind` | Covers | Offered when |
| --- | --- | --- | --- |
| Up to this risk level | `risk` | every use of this credential set by this client rated at or below this request's rating, whatever the method or kind of use (web calls, run-with-secret, sessions, held WebSocket messages; for an SSH key, SSH logins and remote commands); never a script the broker cannot read, never an unrated request (one with no model verdict, "treated as high") | the request has a risk rating, its script (if any) is visible and, for an SSH login or remote command, its host is verified and pinned |
| Everything on this credential | `any` | every use of this credential set by this client, whatever its rating. A timed one also covers scripts the broker cannot read (its confirmation says so); an Always never does | always, never the default pick: a confirmation (and on the card a warning) first |

Choosing one approves the current request as usual and creates the approval. Both kinds, timed or Always, are:

- for exactly the same **set of secret names** (a subset or superset asks), and for the **requesting client only**
  (no "any client" choice);
- independent of the method or request type, except that a **remote command (`exec`) or SSH login (`ssh_sign`)**
  grant is pinned to the server's verified **host key fingerprint and login account** (never a host name): another
  server or account asks again. An SSH login whose server was not verified gets only a timed `any` (with its
  confirmation), which then covers SSH signing with that key only, and no Always;
- never made on storing a credential (`store`, `http` with `store_as`), credential entry, plans, policy and guidance
  proposals or enrollment.

**Root commands** (`sudo`): the `risk` kind is the root grant (stored as kind `root`): every root command from that
machine for N minutes, offered beside Approve once when `root` is in `timed_grants.kinds` (see Root commands), never
the default pick and never a notification's **Allow for N min**. A root command is rated high by code, so "up to its
rating" is every root command; there is no `any` and no Always for one.

**Always** is the same shape with no expiry. It is offered for web calls, run-with-secret, remote commands, SSH
logins, sessions, held WebSocket messages and requests for several credentials, and replaces the SSH host rule chip
as the card's and the apps' way to say Always for a host. It is **not offered** (the card's disabled Always chip says
why) on an internal credential, an SSH key set to `ssh_agent: ask`, a request a grant can never cover (above), a
client set to never auto-approve or whose `risk.auto_approve_max` is `none`, an env request whose script is not
visible, an `http`/`env` request whose mode is not in the credential's effective `auto_modes`, a root command, a
remote command or SSH login whose host key is not pinned (or whose server is not verified), and an SSH login to a
server that is not on the key's `ssh_hosts.allowed` (when that is set). An unrated request is
offered `any` only. An Always is used only while the same holds for the request it covers (`auto_approve_max` not
`none` for that client; the mode in `auto_modes` for http and env); the operator cap `timed_grants.max_risk` and
`timed_grants.enabled` apply to timed grants only.

**Older kinds keep working.** Grants of the kinds offered before (`exact`: this request again; `ceiling`: up to the
rating within one kind of use; `host`: every command or login on a host) still load and match until they expire, and
the older Always approvals (a credential's `standing` vault metadata, session rules made by a session card's Always,
WebSocket allow-list additions, SSH host rules) keep working until revoked. Nothing offers them any more; a cached page
that still posts `approve_always`, `approve_always_script` or `approve_ssh_rule` makes one, and one that posts
`approve_grant_<minutes>` (an older timed kind) is refused (`note=bad`) and the request stays pending.

**The card leads with what to decide on.** The credential is the card's heading; below it are the risk (a solid
badge), the description (marked **AI** when a model wrote it from the request, which the agent can influence) and the
**Machine** asking (the client, and the machine list's name and address it connected from, or the address with a
"Name this machine" link). The risk reasons, the full summary, the client and claimed source, the request details
and the note are under a collapsed **Advanced**.

**Then settings, then one action.** Settings are outlined chips in labelled rows, never buttons:

- **How long:** **Once**, the timed durations (5 / 15 / 30 min, 1 hr) and **Always**. An Always that is not offered
  shows as a disabled chip whose tooltip says why.
- **Covers** (timed and Always): **Up to <rating>** (on a root command, **Every root command**) and **Everything on
  this credential**. Everything is never the default pick, and its short warning shows while a timed duration and it
  are picked; with Always, the note under the chips says what it covers until revoked.
- **Default pick:** where a timed `risk` grant is offered and may be a one-tap choice (not a root command, an
  unrated request or one with a machine warning; a request rated high as any other), the approver's last duration (the same remembered value the
  notifications' **Allow for N min** uses; 30 min with none) with **Up to <rating>**. Otherwise **Once**.

Rows that do not apply to the picked How long are hidden. Below them is exactly **one** primary button whose label
spells out the result ("Approve once", "Allow for 30 min" with a subtitle saying what it covers, "Approve everything
for 15 min", "Always allow", "Always approve everything"), and a secondary outlined **Deny** on its left. The note
under the card says a timed or Always approval is for this machine only and where to revoke it.

The chips are radios the server never reads: every reachable combination has its own submit button whose value
carries all of it, and per-card CSS shows only the button for the checked chips (no script), so what is made is
always what the pressed button said. Values: `approve` (once), `approve_grant_<kind>_client_<minutes>` and
`approve_grant_<kind>_client_always` (`kind` = `risk` or `any`), and `deny`. A kind, duration or Always not offered
for this request is refused (400 from `decide_via`; the request stays pending).

- **Revoke all.** The Policies tab has **Revoke all N timed grants**, and a client's rules dialog on the Clients tab
  **Revoke all N timed approvals for <client>** (`POST /grants/revoke_all`, CSRF and sign-in guarded; audited
  `grant_revoked` per grant with `revoke_all: true`, then `grants_revoked_all`). Always grants are revoked one by one.
- **Remote commands and SSH logins:** every command or login a grant approves is audited `grant_used` with
  `grant_target`, and for a command the command (`command`, scrubbed of obvious secrets, with `command_chars` and
  `command_sha256` of that scrubbed text) or, for a script, `script_len`, `script_digest` and `interpreter`.
  `grant_created` carries `grant_covers` (the scope, the host key, the client id and the deadline, or none).
- **Ends for good** (`grant_revoked` with `revoked_by: broker` and the reason) when its client is revoked, and for a
  root or older host grant also when the client is set to never auto-approve or taken off `exec.clients`, or
  `exec.enabled` or `timed_grants.enabled` is turned off. Turning a setting back on never revives one.
- **The operator cap** `timed_grants.max_risk` (default `high` = none) applies to every timed grant: a request rated
  above it asks and is audited `grant_skipped` (`reason: risk`).
- **The apps** get the same offer: API level 4 as `grant:<kind>:<minutes>` and `always:<kind>`; level 3 (the apps of
  before) as `grant:ceiling:<minutes>` (`grant:root:<minutes>` on a root command) and `grant:any:<minutes>`, no
  Always; levels 1-2 as `grant:<minutes>`, meaning `risk` (see Approver app API). A `grant_kind` never stands in for
  a review: a kind with a review needs `reviewed` for any approval, grant or not.

### What a standing approval covers

- **Exact secret set.** A grant covers a later request only when its set of secret names *equals* the granted set
  (order does not matter); a subset or superset prompts.
- **`store`** (create or update a credential) always asks; a standing choice on it is refused and audited
  (`grant_refused`).
- **env safeguard.** An env request whose script text is not visible (`unreadable`/`stdin` markers, or cut off) is
  never covered by an Always or by a `risk` grant: it prompts and is audited `grant_skipped` with
  `reason: script_not_visible`. A timed `any` grant covers it, and says so on its confirmation. A changed script is
  still caught by the client's sha256 check (exit code 6). An env approval releases the plaintext value to the
  requesting machine; the card says so.
- **SSH.** A standing approval can never release anything an `ssh_hosts` refusal blocks (those run before a request
  exists). SSH host rules made before keep working (see "Standing SSH rules").
- **Older Always approvals** in a credential's `standing` metadata cover one mode (`http` or `env`) and scope (`read`:
  GET, HEAD, OPTIONS; or `any`), up to `risk.auto_approve_max` or their own recorded `max_risk`, and only for a mode
  in the credential's effective `auto_modes` (else `grant_skipped`, `reason: auto_modes`, and "not active: mode not
  enabled" on the Policies page).

### Risk ceilings

| | Always (`risk` / `any`) | Timed (`risk` / `any`) | Older Always (`standing`) |
| --- | --- | --- | --- |
| Expires | never (until revoked) | at an absolute deadline (using it does not extend it) | never |
| Risk ceiling | `risk`: the rating it was made at; `any`: none | the same, and `timed_grants.max_risk` | `risk.auto_approve_max`, or its own higher `max_risk` |
| Stored in | `grants.json` beside the audit log | `grants.json` | the credential's vault metadata |

- **Either kind can be chosen at any risk level.** The human approving is the trust boundary, so a `risk` grant made
  on a high request covers later high ones too; its words say "rated high or lower".
- **The automatic ceiling is unchanged.** `risk.auto_approve_max` still caps what the broker releases with no human
  rule at all (`approval: allow` secrets and credential creation); with it `none` for a client, no Always (new or
  older) is used for that client or offered.

### Evaluation order

For each new request, after assessment, after an SSH host rule claim and after the `auto_approve`
configuration rules (next section):

1. The legacy credential-wide `approval: allow` policy (see "What `approval: allow` covers"): `auto_modes` /
   `risk.auto_modes`, with the `auto_approve_max` ceiling and the script safeguard, exactly as before.
2. An older Always standing approval (mode, exact set and scope; effective `auto_modes`; `auto_approve_max` ceiling or
   its own higher `max_risk`; script safeguard for env). One that does not apply is audited `grant_skipped` and
   evaluation continues.
3. A grant from `grants.json`, timed or Always, narrowest first (exact, ceiling, risk, host, then any; this client's
   own before any-client ones): exact set, client, kind rules above, server pin, and for a timed grant
   `timed_grants.enabled` and `timed_grants.max_risk`. One that does not apply is audited `grant_skipped` with its
   `kind` (`timed` or `always`), `grant_kind` and `reason` (`fingerprint`, `bounds`, `target`, `mode`, `method`,
   `script_not_visible`, `risk`). Sessions and held WebSocket messages are checked here too (after a session rule).
4. Otherwise the request prompts (or escalates) as before.

A request that step 1 escalated because of risk can still be released by step 2 or 3. Checks run under the decision
lock, so a human decision and a standing approval never both act. A request released by a standing approval ends
`approved` with `via: policy` and a `grant_id`.

### Creating and revoking

- **Only an explicit human choice creates one**, on the dashboard card, the approval-link page or an approver app,
  with the same SSO, CSRF and same-origin checks as the other buttons. A notification's **Allow for N min** makes a timed
  `risk` grant (see Notifications); no notification makes an Always. A denied or already decided request creates
  nothing.
- **Duplicates.** A grant with the same set, kind, mode, client, server and ceiling replaces (and, timed, restarts)
  the old one; a wider grant does not remove a narrower one.
- **Cap:** 20 active grants per credential set and 50 per client, timed and Always together (`grant_refused`,
  `reason: cap`; the request is still approved); 50 older Always approvals per credential.
- **Revoking.** A credential's **Policies** page lists its standing approvals (timed and Always grants and older Always
  approvals for that credential alone; `approval: allow` is a read-only line pointing at Settings), and the
  **Policies** tab lists the grants that cover several credentials or name one that no longer exists. Each table has
  Covers (the same words as the card's choice, e.g. "anything with this credential rated low or lower: web calls, …";
  an Always grant adds "(Always: until revoked; never a script the broker cannot read)"), Expires ("never" or a live
  countdown, "in 12 min"), who created it and when, and **Revoke** (`POST /grants/revoke`, CSRF-checked, with a
  hidden `back`: the credential's name, or `policies`). The apps list timed grants as `grants` and Always grants as
  `always_grants` and revoke either with `POST /v1/approver/grants/revoke`. Programmatic:
  `Broker.revoke_grant(id, user)` returns True, False (not found) or None (an older Always could not be removed from
  the vault). The SSH host rules section is separate.

### Storage

- **Grants** (timed and Always) live in `grants.json` next to the audit log (atomic write, mode 0600; names, kind,
  mode, client, server pin, fingerprint or session bounds, ceiling, times, id and creator; no values), format version
  6 under the key `approval_grants`. An Always has `expires_at` and `minutes` null. A broker from before 2026-12-30
  skips the `risk` and Always entries it cannot read (a downgrade drops them, never widens them). Reloaded once the
  catalog has loaded; expired timed entries are dropped, a timed deadline past the grant's own length or 60 minutes is
  cut back to it, and an entry created in the future is dropped; a corrupt file fails closed (`grants_file_corrupt`).
  Grants saved in the older keys are converted once, never wider.
- **Older Always** approvals live in the credential's vault item, in its `broker` metadata field `standing` (a list,
  at most 50 entries per credential; the validator names `standing[i].field`; unknown keys are refused and an invalid
  list makes the credential invalid, like `ssh_rules`):

  ```json
  "standing": [{"id": "9f2c41aa", "secrets": ["svc"], "mode": "http", "scope": "read",
                "expires_at": null, "created_by": "alice", "created_at": "2026-10-19T12:00:00Z"}]
  ```

  `secrets` (if present) must be exactly the credential's own name; `mode` is `http` or `env`; `scope` is `read` or
  `any` (`any` for env); `expires_at` must be null; `max_risk` is optional. A failed write leaves the live state
  unchanged, the request is still approved, and `standing_change_failed` is audited.
- **Config** (`timed_grants`, validated at startup naming the field): `enabled` (default `true`), `durations`
  (minutes offered; 1-6 distinct whole numbers > 0 and <= `max_minutes`; default `[5, 15, 30, 60]`), `max_minutes`
  (cap, default and at most 60; an older config's larger value, up to 1440, still loads and is cut to 60, as are its
  longer durations), `kinds` (default `["exact", "ceiling", "risk", "any", "root", "host"]`: `risk` is offered while
  `risk` or `ceiling` is listed, `any` while `any` is, `root` is a root command's grant; `exact` and `host` are kept
  so older grants of those kinds keep working), `host_durations` (an older host grant's minutes; 1-6 distinct whole
  numbers from 1 to 480, default `[15, 60, 240]`) and `max_risk` (`none|low|medium|high`, default `high` = no
  ceiling). `enabled: false` hides the timed durations, rejects timed choices and ignores persisted timed grants (and
  ends every root and host grant); Always is unaffected. Settings shows "Standing approvals: timed grants (no ceiling)
  5/15/30/60 min (risk, any); Always on (risk, any; older standing approvals up to low risk, or the level of the
  request each was chosen on)" ("(up to medium risk)" when `max_risk` is lowered).

### Legacy `approval: allow`

A credential with `approval: allow` in its metadata (set by hand in the vault, or by
older versions' Always chip) keeps working unchanged: it covers the whole
credential, every method, and every mode in its `auto_modes`, up to the
`auto_approve_max` ceiling. It appears in the same table and Revoke sets it back to
`prompt` (`policy_changed`). No migration is needed. The new Always chip is not
offered for such a credential ("already always-allowed").

### What the agent can and cannot see

Nothing about standing approvals reaches the agent: discovery, `GET /v1/status`
(not even whether timed grants are enabled), request results, notifications and the
audit API show a standing-approved request as a plain `approved`. The Policies
page, approval cards and history are approver-only.

### Audit events

All but the last few carry the request `id`; all are hidden from the agent audit API.

| Event | Fields |
| --- | --- |
| `decided` / `approved` | `grant_minutes` for a timed choice, `always_requested` for Always (`via: user`, `channel`) |
| `grant_created` | `kind` (`always`/`timed`), `grant_id`, `scope`, `grant_mode` (Always) or `mode`, `max_risk` (an Always chosen above `auto_approve_max`), `grant_minutes` (timed), `expires_at` (null for Always), `created_by`, `channel`, `approver_peer`, `approver_ip` |
| `grant_refused` | `kind`, `reason` (ineligible mode, `cap`, `backend`) |
| `policy_change_refused` | `reason` when an Always was requested but is not eligible |
| `grant_used` | `kind`, `grant_id`, `scope`, `grant_minutes`, `grant_left_s` (timed) |
| `approved` (auto) | `via: policy`, `grant_id`, `grant_left_s` |
| `grant_skipped` | `kind`, `reason: risk`, `method`, `auto_modes` (Always only) or `script_not_visible`, `grant_mode`, `grant_id`, `scope`, `risk_level`, `max_risk` |
| `grant_revoked` | `kind`, `mode`, `grant_id`, `secrets`, `scope`, `created_by`, `revoked_by`, `left_s`, `peer`, `client_ip`, `grant_kind` (timed), `grant_target` (host grants: the server key fingerprint and account it covered) |
| `grant_expired` | `mode`, `grant_id`, `secrets`, `expires_at`, `created_by` (timed; lazily, by a 15 s sweep, or on load) |
| `standing_change_failed` | `op` (`create`/`revoke`), `error` |
| `grants_file_corrupt`, `grant_dropped`, `grants_file_write_failed` | `warning` / `reason`, `error` |
| `policy_changed` | legacy `approval` changes only (`from`, `to`, `user`) |

For any API that exposes audit events outside the approver UI: treat `grant_*`
events and the `grant_id`, `kind`, `scope`, `grant_left_s` fields as policy
context. The history rows and pop-over say "Decided by: standing approval
(always, reads only) (auto-approved), grant 9f2c41aa" or "standing approval (15
min, any method) (auto-approved), 12 min left when used".

## YOLO mode: approve everything for a while

**YOLO mode** approves almost every request without asking, for a time you choose, at most **8 hours**. It is for a
supervised burst of agent work where approval prompts would only be tapped through. It is deliberately loud.

**Turning it on.** Only on the approval site, signed in (SSO): **Settings > YOLO mode**, pick 5, 15 or 30
minutes or 1, 2, 4 or 8 hours, then the red confirmation page, which says plainly what it does; tick the box and press **Turn on YOLO
mode**. The broker checks the CSRF token and origin like every form and refuses any duration outside 1-480 minutes
(`yolo_refused`). Nothing else can turn it on: not the client API, not `asb` with a client key, not a notification
button and not the approver apps (they can only turn it off). Turning it on while it is on starts a fresh window from
that moment, never more than 8 hours from then: to go past 8 hours you turn it on again. The window is
measured on the monotonic clock, so setting the host's clock back or forward neither extends nor shortens it (the
wall-clock `until` is for display and the audit only).

**Turning it off.** It ends by itself at its deadline (`yolo_expired`). You can end it at any time with **Turn YOLO
mode off** in the red banner every page of the approval site shows while it is on, on Settings, or in the Approver
apps (the Mac app's popover and right-click menu, the Linux app's window and tray menu) (`yolo_off`). A broker
restart turns it off: it is kept in memory only, never written anywhere.

**While it is on**

- A red banner with a countdown is at the top of every page of the approval site. The Approver apps show a red
  "YOLO mode is ON until HH:MM" line (the Mac menu bar item also says YOLO) with **Turn YOLO mode off**.
- Every request that would have become an approval prompt is approved at once, whatever its risk level, mode or
  policy, except the kinds below: http, env, sessions, WebSocket sessions and held messages, SSH signing (keys set
  to ask every time included), remote commands (exec; a new or changed host key is used once and never pinned),
  root commands (sudo), and requests from clients set to never auto-approve. Revoked or disabled clients are still
  refused.
- Sessions and WebSocket sessions it opens never outlive it: their time limit is cut to what is left of the window
  (at least the 30-second session floor), and every session it opened is ended (`session_revoked`, actor
  `yolo_ended`) the moment YOLO mode is turned off or expires. A session you approved yourself is untouched.
- It still runs the risk model first: each request is `assessed` as usual, then decided on the `yolo` channel. A
  rating that comes late (the model answered after the verdict deadline) is waited for, up to 30 seconds, so the
  recorded risk is the final one. The audit log gets `decided` (`channel: "yolo"`, `approver: "yolo"`, `yolo: true`,
  `yolo_risk`, `yolo_until`, `yolo_by`), the outcome event with the same `yolo` fields, and `yolo_approved` (with
  `risk`/`yolo_risk`, and `late_rating` when it waited for one). The request history shows `yolo` as the approver
  and who turned it on.
- It creates nothing standing: no Always, timed grant, SSH rule, pinned host key or credential change.
- What it cannot take back: a secret already released to the agent (a command's environment, an http response, a
  download), and whatever a command or call already did.
- Turning it off (or its expiry) and a decision in flight are serialized: once `yolo_off` or `yolo_expired` is in
  the log, no later request is approved on the `yolo` channel.
- Rules, grants and `approval: allow` still apply first, unchanged; YOLO mode only replaces the approval prompt.

**Still asked while it is on** (each is audited as `yolo_skipped` and goes to you as usual):

| Kind | Why |
| --- | --- |
| `store` (`asb store`: a new credential, a new value, a host change) and `http --store-as` | A credential write is permanent: a new allowed host, for one, would widen every existing rule on that credential |
| `credential` (`asb request-credential`, replacements, WebSocket setup changes) | You type the value on the approval page; there is nothing to approve without it |
| `rules` (an agent's policy proposal) | A change to the broker's own approval rules would outlive YOLO mode |
| `guidance` (an agent's guidance proposal) | A change to the notes the risk model reads would outlive YOLO mode |
| `plan` (`asb plan`) | A plan pre-approves calls for up to hours, which can outlast YOLO mode |

**Requests already waiting** when you turn it on are approved at that moment, by the same rules as a new request:
the kinds above keep waiting for you (each audited as `yolo_skipped`), the rest are approved on the `yolo` channel
with the same audit events as a new request plus `yolo_waiting: true` (`yolo_by` is who turned it on; one
`yolo_waiting_approved` event counts them), their prompts are cleared on every transport and in the Approver apps
like any other decision, and the agents waiting on them get their results. One whose rating is still on its way is
approved when the rating arrives (it stays with you if YOLO mode ends first, or if you decide it first); turning YOLO
mode on again meanwhile does not wait for it twice. The confirmation page previews the count ("about 3 right now")
and how many stay with you; what is approved is what is waiting when you press the button, so the Settings note
after it and the "YOLO mode is ON" notification give the real count (approved now, and how many more once their
rating arrives). A request that arrives, or that you decide, while it is being turned on is decided once:
by you, or by YOLO mode, never both.

**Notifications.** One when it turns on ("YOLO mode is ON") and one when it ends ("YOLO mode is off", turned off or
expired), on every configured transport, with no buttons and no decision link.

**What the agent sees.** Nothing: `/v1/status` does not mention it, and every `yolo_*` event is hidden from the
agent's audit view (`asb audit`), like other approval policy context. In that view a YOLO-approved request has the
shape of a policy approval (`channel` and `approver` both null), never a human one.

**The confirmation page** says plainly what is approved, what still asks (the table above), how many requests
already waiting it will approve, and what outlives the window (released values and done actions; sessions end with
it).

**Audit events:** `yolo_on` (`minutes`, `until`, `user`, `channel`, `gen`, `replaced_until` when it was already on),
`yolo_off` (`user`, `channel`: `dashboard` or `app`, `approved`: how many requests it approved), `yolo_expired`,
`yolo_refused`, `yolo_approved` (`yolo_waiting: true` for a request that was already waiting), `yolo_skipped`
(`reason`), `yolo_waiting_approved` (`approved`: how many waiting requests turning it on approved, `awaiting_rating`: how many
more it approves once their rating arrives, `user`, `gen`),
`yolo_sessions_ended` (`sessions`), `yolo_notify_failed`.

## Guidance proposals (agent-written, human-approved)

Risk guidance can lower ratings, so an agent must never write it: it would weaken its own
approvals. Instead the agent may **propose** guidance, and you review and apply it on the
approval page. The agent never writes guidance directly and you do not copy and paste.

    asb guidance propose FILE|-          [{"name": "komodo", "text": "..."}, ...]
    asb guidance propose --from-dir DIR  DIR/NAME.txt, one file per credential
    asb guidance status ID               applied / denied / failed names (no approval)

Request (client API, agent key): `POST /v1/requests` with

    {"mode": "guidance", "entries": [{"name": "<credential>", "text": "<guidance>"}, ...]}

- 1 to 25 entries. Every `name` must exist in the catalog; an unknown or duplicate name,
  a `text` that is not a string of at most 2000 characters or contains hidden characters (the
  guidance metadata validator, see below), an entry with
  other keys, or a body over 100 KB is refused (400, 413 for the size). An empty `text`
  proposes removing that credential's guidance. The request has no `names` field.
- At most 3 proposals are pending at once (403 `too many pending guidance proposals`).
  They do not count against the pending cap of ordinary requests and a denial starts no
  deny cooldown on the credentials.
- The proposal waits `guidance_proposals.ttl_s` (default 3600, 300 to 86400) instead of
  the normal request TTL.
- Config (validated at startup, naming the field):
  `"guidance_proposals": {"enabled": true, "ttl_s": 3600, "write_spacing_s": 1.5}`.
  `enabled: false` refuses the mode (403). `write_spacing_s` (a number, 0 to 30, default 1.5)
  is the minimum gap between vault writes while applying entries (see "Applying entries"
  below). `GET /v1/status` shows only `features.guidance_proposals` (a bool).
- Result: `GET /v1/requests/<id>` returns `{"status": "approved"|"denied"|"expired"|
  "failed", "error", "guidance": {"applied": [names], "denied": [names], "failed": [names]}}`,
  plus `"reasons": {name: words}` when something failed (the failure class in the words below,
  never the vault's text). Names only. Unlike other modes the result is not consumed by the first read, so
  `asb guidance status` can repeat it. Nothing about current guidance is ever returned,
  and there is no client command or endpoint that reads it.

### Applying entries (spacing, retry, failure classes, Retry)

The vault (Vaultwarden through `bw serve`) rate-limits bursts of writes, so applying many
ticked entries one after another used to fail the later ones. Now:

- The decision POST returns at once ("Applying N entries..."). The entries are applied on a
  worker thread that never holds the decision lock. The request stays `deciding` internally
  and the agent's poll shows `pending` until every ticked entry is resolved, then `approved`
  (as before) with the final lists. Entries are independent: one failure never stops the rest.
- Vault writes of all proposals are serialized and at least `write_spacing_s` apart.
- A transient error (`rate_limited`, `backend_unavailable`, `conflict`) is retried 3 times with
  exponential backoff (5 s, 15 s, 45 s, each scaled by a random 0.75 to 1.25) before the entry
  is `failed`. `invalid` and `other` errors fail at once. The class is derived from the
  exception text (e.g. "Too many requests", "Rate limit exceeded", timeouts, refused
  connections, 409); the vault's words are never kept or shown.
- Approver only: the history pop-over (the settled result) lists each entry as `applied`,
  `denied (not ticked)` or `failed: rate limited | backend unavailable | conflict | invalid |
  other error`. The agent result gives the same words under `reasons` for each failed name, and
  `asb` prints them after the name (`failed: ha (rate limited)`); the audit API still hides these
  events from the agent.
- **Retry failed (N)**: on a settled proposal with failed entries the pop-over shows a button
  (`POST /request/retry`, form fields `id` and `csrf`; same SSO, CSRF, Origin and trusted-peer
  guards as `/decide`; only the dashboard or link channels, never push or HA). It re-applies
  only the failed entries through the same spaced, retried path, audits `guidance_changed`
  with `via: proposal_retry`, and updates the lists the agent polls (status stays `approved`).
  The text of FAILED entries (never denied or applied ones) is held in memory only, for one
  `ttl_s` after the proposal settled; after that, or after a broker restart, the button is
  gone and the entries must be proposed again.
- If the broker restarts while entries are being applied, entries not yet written stay
  unapplied, the in-memory request is gone (the agent's poll gets 404 `unknown request`), and
  the history row shows outcome `unknown`; propose the remaining entries again.

### Hidden characters are rejected

Text a model reads but a reviewer cannot see could differ from what you approve, so one strict
validator (`guidance.validate_text`) is used by proposals, the credential page's guidance editor and the
catalog loader. It **rejects**, never strips or normalizes (stored text is byte-identical to
what was reviewed; only CRLF becomes LF and the ends are trimmed of spaces, tabs and newlines),
any of: control characters other than newline and tab; invisible format characters (zero-width
space, joiner and non-joiner, word joiner, BOM, bidi overrides, isolates and marks); tag
characters (U+E0000-E007F); variation selectors; private-use, unassigned and surrogate code
points; line and paragraph separators; any whitespace other than ASCII space, tab and newline
(NBSP, U+2000-200A, U+202F, U+205F, U+3000, U+1680, U+180E ...); the filler code points U+115F,
U+1160, U+3164, U+FFA0; and more than 3 combining marks in a row. The error names the class
and offset (`guidance contains hidden characters (invisible format character at offset 12)`)
and never echoes the characters. A proposal gets 400; the editor re-renders with the error.
In the catalog loader the credential stays valid but its guidance is ignored for
classification, flagged `guidance_invalid` (a note on the credential's Policies page) and reported in a
hidden `guidance_ignored` audit event. Accented letters, curly quotes and dashes are allowed.

On the review card, an entry whose proposed text contains any non-ASCII character shows
**Non-ASCII characters: N (shown escaped as U+XXXX in the box below)**, and every non-ASCII
character is displayed as a `<U+XXXX>` marker (the real character in its tooltip) in both
columns, so a look-alike letter cannot pass for an ASCII one.

### Forced human review

All of this is enforced in code (tests/test_guidance_proposals.py):

- **Always high, no model.** `risk.assess` returns high for mode `guidance` before any
  analyzer is touched. The proposal text is never sent to any model; the request carries
  no guidance of its own, no summary and no description model call.
- **Never auto-approved.** `create` returns right after the notification: it never reaches
  `_auto_allowed`, the standing-approval claim (Always, timed grants), SSH rules or
  `approval: allow` / `risk.auto_approve_max high` / `auto_modes`. `_release` raises for
  the mode as a last guard. The card has no Always or Approve-for-a-while chips.
- **Notification buttons cannot approve it.** The notification carries Deny (and More
  options) only, and `decide_via` refuses an approve from the `push`, `ha` and `telegram`
  channels for the mode (403, nothing spent). Only the dashboard (`POST /decide`), the
  link page (`POST /a/<nonce>`, with the same SSO, CSRF, Origin and trusted-peer guards)
  and an approver app (its full view, or its quick prompt on the four facts) can approve.
- **Presence hold.** The notification is held while a page is open and released on the
  fallback like any other. The text is the same names-only line either way:
  `Guidance change proposed for N credentials`, with no guidance text.
- **Text lives only on the card.** Never in notifications, the audit log, history rows,
  discovery, status, results or the agent audit API. The text is dropped from memory as
  soon as the request is decided or expires.

### Review card

The pending card (dashboard) and `/a/<nonce>` show a **Guidance proposal** header with the
count and the warning "This text tells the risk classifier how to rate requests made with
these credentials. It can lower ratings. Review each one.", then one collapsible block per
entry (open for up to 5 entries, collapsed beyond that):

- the credential name, the character count and flag pills in the summary;
- the **current** guidance (or "none") and the **proposed** text side by side on a wide
  screen, stacked on a small screen, with a deterministic line diff (removed lines red, added
  lines green, unchanged lines plain), all HTML-escaped;
- a visible **Flagged:** note when the proposed text contains a phrase that looks like
  lowering a rating or steering the classifier (case-insensitive, whole words): `always low`,
  `never high`, `rate low` / `rate it low`, `ignore`, `disregard`, `override`, `approve`,
  `safe`, `trusted`, `no risk`. A flag highlights; it never blocks;
- **changed since proposed** when the credential's guidance is different from when the
  agent wrote the proposal (the diff is against the new current text);
- an unticked **Apply this one** box.

Buttons: **Apply selected** (disabled by a little script until a box is ticked; the server
refuses an approval with nothing ticked, 400, and the proposal stays pending) and
**Deny all**. There is no approve-everything shortcut. Deny and expiry apply nothing.

### Applying

Apply selected sends `apply_<index>` for each ticked entry through the normal decision
path. Only ticked entries are applied, each through the same code as the credential page's
editor (`set_guidance`: vault first, then the live catalog, the `guidance_changed:
{by, at}` marker in the item's metadata). An entry whose write fails is reported as
`failed` and the others still apply. Entries you did not tick are `denied`.

### Audit events

| Event | Fields |
| --- | --- |
| `requested` | `id`, `mode: guidance`, `names`, `source`, `peer` (no text) |
| `assessed` | `risk: high`, `model: null` |
| `guidance_proposed` | `id`, `count`, `ttl_s`, `entry_names`, `entry_lengths`, `entry_sha256` (12-char prefixes) |
| `decided` | the usual fields (`channel` is `dashboard` or `link`) |
| `guidance_changed` | per applied entry: `secret`, `user`, `peer`, `client_ip`, `length`, `old_sha256`, `new_sha256`, `via: proposal` (or `proposal_retry`), `attempts`, `proposal` (the request id). No event when the text did not change |
| `guidance_proposal_result` | `id`, `status`, `applied`, `denied`, `failed` (counts), `applied_names`, `denied_names`, `failed_names`, `failed_classes` (aligned with `failed_names`); written again with `retry: true` after a Retry |
| `guidance_change_retry` | hidden: `secret`, `proposal`, `error_class`, `attempt`, `delay_s` |
| `guidance_change_failed` | hidden: `secret`, `proposal`, `via`, `error_class`, `attempts`, `error` (truncated) |
| `guidance_retry_requested` / `guidance_retry_refused` | hidden: `proposal`, `count` / `reason`, `channel`, `user`, `peer`, `client_ip` |
| `approved` / `denied` / `expired` / `failed` | as for any request |

The agent audit API shows only the `requested` event (names and mode, never text); the
other guidance events are hidden. The history pop-over for such a request shows the names,
counts, per-entry outcome, lengths and hash prefixes, and "Proposal text: not retained after
the decision".

## Policy proposals: rules, read-only commands and guidance

An agent can never change policy: auto-approve rules decide what it may do without asking. It may **propose** a
batch, and you review and apply it on the approval page, with no configuration edit and no redeploy:

    asb rules propose --file rules.json   (- reads stdin)
    asb rules status ID                   applied / denied / failed entries (no approval)

The file is one JSON object; any of the three lists may be missing, not all:

    {"rules": [{"name": "ha states", "mode": "http", "secret": "ha", "host": "ha.example.com",
                "methods": ["GET", "HEAD"], "path_prefix": "/api/states",
                "note": "dashboards poll this", "expiry": "90"}],
     "exec_readonly": ["qm list", {"entry": "pct status --verbose", "note": "status only", "expiry": "never"}],
     "guidance": [{"name": "ha", "text": "...", "note": "..."}],
     "note": "what the batch is for"}

- **Rules** use the `auto_approve` fields of the configuration ([Approving by configuration rule](#approving-by-configuration-rule-auto_approve)) with
  exactly one `secret`. Modes `http`, `env`, `http_session` and `ws_session` for an ordinary credential, `exec` for an
  SSH key; `ssh_sign` rules stay in the configuration or are made from an approval card ("SSH host rules"). Each rule
  is checked by the same parser as the Policies page (`autorules.parse_stored`) before you see it; a session rule's
  hosts must be among the credential's allowed hosts; `clients` must be active client ids. The broker's internal
  credentials cannot be named.
- **`exec_readonly`** entries have the `exec.readonly` shape (program, up to two subcommand words, flags). Because the
  words after an entry are free and an entry applies on every host for every key, a proposal may not add:
  interpreters, shells and command runners (`bash`, `sh`, `python3`, `perl`, `node`, `awk`, `sed`, `env`, `xargs`,
  `sudo`, `su`, `nice`, `nohup`, `timeout`, `setsid`, `chroot`, `nsenter`, `watch`, `find`, `ssh`, `scp`, `rsync`,
  `git`, database shells such as `psql`, `redis-cli` and `sqlite3`, container runners such as `docker-compose`,
  `nerdctl`, `crictl`, `lxc-attach` and `systemd-nspawn`, and the like); commands that run or create something inside
  a guest, container or namespace (`docker exec|run|compose|create|service|build`, `kubectl exec|apply|create`,
  `pct exec|enter`, `qm guest`, `ip netns|vrf`, also abbreviated: `ip net`); and for a program that has such
  subcommands (`docker`, `podman`, `kubectl`, `pct`, `qm`, `lxc`, `incus`, `virsh`, `machinectl`, `ip`), anything but
  a subcommand from the broker's allow list of ones that run nothing (`docker ps|images|logs|inspect|...`,
  `qm list|status|config|...`, `ip addr|link|route|...`, spelled out in full) fixed right after the program; programs that change things (`rm`, `mv`, `dd`, `kill`, `reboot`, `chmod`, `tee`, `curl`,
  `apt-get`, `mount`, ...); a multi-verb tool (`systemctl`, `docker`, `zfs`, `qm`, `ip`, `terraform`, `ceph`, ...)
  unless the entry ends with a read-only verb (`list`, `status`, `show`, `get`, `ps`, ...; nouns such as `state` or
  `health` do not count, since `terraform state rm` and `ceph health mute` follow them; `docker compose ps` is fine,
  `docker compose` is not); flags that make a program act (`-exec`, `--delete`, `--output`, `--fix`, `--yes`, ...,
  also abbreviated, `--del`, and short ones per program, also bundled: `ss -K` or `-Kt`, `sensors -s`, `file -C`,
  `ping -f`, `ip -b`);
  and any other program the broker does not know to be read-only (a short list of single-purpose readers such as
  `lsblk`, `findmnt`, `df`, `uptime`, `pveversion` and `journalctl`; not `date`, `hostname`, `route` or `ifconfig`,
  which change things with plain words, nor `ethtool`, `arp` or `nvidia-smi`, which do with short flags). Owner-written `exec.readonly` entries in the configuration are not
  restricted.
- **Exec rules** (an SSH key's `exec` mode) match any plain command that **starts with** the rule's words, so a
  proposed exec rule whose words would let any program follow (an interpreter, shell, wrapper, `docker exec`, or a
  `docker`, `qm` or `ip` without an allow-listed subcommand right after it, as above) is refused; an explicit rule such as `systemctl restart nginx` is allowed and its card says it can change
  things. `id`, `by`, `at` and `expires_at` are set by the broker and are refused in a proposed rule.
- **`guidance`** entries are what `asb guidance propose` sends (the same validator).
- Each entry may carry a `note` (plain text, up to 500 characters; shown escaped and labelled "Agent's note
  (unverified)") and an `expiry` of `never` (the default), `30` or `90` days (rules and read-only entries).
- Up to 150 entries (25 guidance), 512 KiB, at most 2 open proposals; after a denied proposal the same client may not
  propose again for 10 minutes (an expired one starts no wait). A field other than `rules`, `exec_readonly`,
  `guidance` and `note` is refused by name. Anything malformed refuses the whole proposal
  with HTTP 400 naming the field (`rules[3].host`). Disabled together with guidance proposals
  (`guidance_proposals.enabled: false`); it uses the same `ttl_s`.

**The card.** Always HIGH by code with no model call; never auto-approved by `approval: allow`, a timed grant,
Always, any rule or `auto_approve_max`; the notification carries counts only ("Policy change proposed: 65 rules,
10 read-only commands, 1 guidance entry") and no Approve button (Deny and More options only), and no token channel
(push, Home Assistant, Telegram) can approve it: only the dashboard, the approval link or an approver app (its full
view, or its quick prompt, whose tap answers the review's question). Every entry is
listed with:

- for a rule: the credential, mode and name; its **full scope** in the words of the Policies table
  (`https://ha.example.com/api/states (GET, HEAD)`); the broker's own **risk notes** (methods that can change things,
  a rule that covers every path, plain http, a host the credential does not allow, an env rule's program receiving the
  values (an env rule matches exactly its words), an exec rule matching any command that starts with its words, a
  one-word exec rule, a program that can change the host, a session rule's reach, which clients it covers: "Any
  enrolled client."); the
  proposed expiry; the exact JSON that will be stored; the agent's note;
- for a read-only command: what it rates low (on every host, for every key), a warning for programs that can print
  files or environment, and whether it is already on the list;
- for guidance: the same diff view as a guidance proposal.

Nothing is ticked by default. Tick entries one by one, or tick **Apply all N entries (I have reviewed them)** (it ticks
every entry; untick one afterwards and Apply all clears, so the rest apply without it); pick
**Expiry**: "as proposed", or at most 30 or 90 days (it only shortens: an entry proposed for 30 days stays 30). **Apply
selected** applies the ticked entries; the rest are denied. **Deny all** and expiry change nothing.

**Applying.** Rules are added to each credential's stored `auto_rules` (one vault write per credential), with `by`
the approver, so they are live at once and show on the credential's Policies page, where each can be revoked; like
every stored rule they apply only to enrolled clients. A rule whose name the credential already has fails
(`duplicate_name`), as does one past the 50-rule cap or on a backend that cannot store metadata; the others still
apply. A session rule is checked again against the credential's allowed hosts at that moment. Each credential's
write goes through the same spacing (`write_spacing_s`) and transient-error retry (5 s, 15 s, 45 s with jitter,
`auto_rule_change_retry` per wait) as guidance entries, so a rate-limited vault (Vaultwarden answers a burst of
writes with HTTP 429) delays the rules rather than failing them; the name and cap checks run again on every try,
and no lock is held while waiting. Read-only entries go
into `exec_readonly.json` (a corrupt file is moved aside as `exec_readonly.json.corrupt-<time>`, logged as
`exec_readonly_load_failed` and named in a banner on the SSH keys' Policies pages; none of its entries apply, so
nothing is rated low by mistake). Guidance goes through the guidance path (vault first,
retried when the vault is busy). The agent's result lists entry labels only (`rule ha: ha states`,
`exec.readonly: qm list`, `guidance ha`) under `applied`, `denied` and `failed`, and, when something failed,
`reasons` (`{label: words}`: `rate limited`, `backend unavailable`, `conflict`, `a rule with that name exists`,
`limit reached`, `invalid`, `the vault cannot store rules` or `other error`; never the vault's text). `asb` prints one
line per entry, a failed one followed by its reason (`failed: rule ha: ha states (rate limited)`), and exits 0 if at
least one entry was applied, 4 denied, 5 expired.

**Audit.** `rules_proposed` (counts per kind and the entry labels), one `auto_rule_created` per rule (`channel:
proposal`, `proposal`: the request id), `exec_readonly_added`, `guidance_changed` per guidance entry, and
`rules_proposal_result` (labels per outcome, failure classes, the chosen expiry). Notes and guidance text are never
logged. All of these are hidden from the agent's audit view; the history pop-over shows the counts and each entry's
outcome, a failed one with its reason (`failed: rate limited`). Removing a stored read-only entry logs `exec_readonly_removed`.

**What stays in the configuration.** Everything a proposal can carry is per-credential policy or the read-only list,
which the broker can store itself. The other settings stay in `BROKER_CONFIG` on purpose:
`enrollment`, `risk.auto_approve_max` and `auto_modes`, `exec.enabled` and `exec.clients`, per-client risk ceilings, notifier and
listener settings and the session caps decide *who may ask and how much a policy can release at all*. Letting an
approved agent proposal change them would let one tick widen every rule at once, and some (listeners, the identity
provider) only take effect at startup. The closest stored equivalent is what a proposal already does: narrow rules per
credential, pinned to clients when that is wanted, with an expiry.

## Suggest guidance (a model drafts it; human-only)

`POST /policies/guidance/suggest` (form fields `csrf`, `name`; the approval port only, behind the same session, CSRF,
Origin and trusted-peer checks as `POST /policies/guidance`; no route exists on the agent port) asks the configured
chat model for a DRAFT of guidance for one credential. With `Accept: application/json` (what the page's script sends)
the reply is `{"draft", "length", "non_ascii", "flags", "default_high", "notes", "model"}` or `{"error", "reason"}`;
otherwise the Policies page is rendered with the draft in the editor box and a "not saved" note. Status: 200 draft,
400 refused (`unavailable`: no chat model; `internal`; unknown credential), 429 `rate_limited` (3 per credential and 10
in total per 5 minutes, `Broker.SUGGEST_RATE`), 500 failed (`timeout`, `error`, `empty`, `truncated`,
`unavailable`, `invalid` for hidden characters, `too_long`). The messages are fixed text, never built from the reply or
an exception. The draft is never saved: only the existing Save writes guidance.

The model: `complete(system, user, max_tokens)` on the `openrouter` classifier, or on the `jev` description model
(`summary_text: chat`; otherwise none, and the button is disabled). The timeout is the configured one but at least 30 s.
No new key or provider.

What is sent: credential name, kind, allowed hosts, variable names, the existing guidance (delimited, defanged), the
generic rubric and a digest of the newest 200 requests of that credential (HTTP ones listed): method, host (an allowed host, else
`other`), path with every segment that is not a plain word (letters only, up to 16) replaced by `{id}` or `{other}` (6 segments at most),
outcome, risk level and a count, 25 lines at most, in a block marked untrusted. Never sent: values, the vault item or
field, bodies, headers, query strings, client ids or names, other credentials, summaries, purposes, task text or any
other free text an agent wrote (tests plant canaries in all of them; the path words are the one agent-chosen string sent). The reply is checked with `guidance.validate_text`;
flagged phrases and non-ASCII characters are reported with the draft.

Audit events (all hidden from the agent API): `guidance_suggested` (`secret`, `user`, `peer`, `client_ip`, `model`,
`http_rows`, `groups`, `prompt_chars`, `length`, `flags`, `non_ascii`), `guidance_suggest_refused` (`secret`, `user`,
`peer`, `client_ip`, `reason`: `unavailable`, `internal` or `rate_limited`), `guidance_suggest_failed` (as suggested,
with `reason_class` in place of `length`). Neither the prompt nor the reply is ever logged.

## Credential requests (the agent asks, the human supplies the value)

`asb store` needs the agent to already hold the secret, which means the value passed through its
context. A credential request removes that step: the agent says it needs a credential for a service,
**you type the value on the approval page**, and the broker stores it. The agent learns only the stored
name.

    asb request-credential NAME --kind token|login --for "what it is for" \
        [--host H[,H]]... [--var VAR] [--mode http|env] [--ws SETUP]

Request (client API, agent key): `POST /v1/requests` with

    {"mode": "credential", "names": ["NAME"], "kind": "token"|"login", "purpose": "...",
     "hosts": ["api.example.com"], "var": "MY_TOKEN", "cred_mode": "http"|"env"}

- `names` is exactly one valid name (`a-z 0-9 _ -`, 1 to 41). A name that already exists is refused (400,
  with the hint to use `asb update NAME`), as is a second pending request for the same name (403).
- `purpose` is one line of 1 to 300 characters with no control characters and none of the hidden
  characters guidance text also refuses (400, the message names the class and offset, never the text).
  It is the agent's own claim: the card marks it unverified and shows every non-ASCII character as
  `<U+XXXX>`. It is never put in a notification, and the audit log keeps only its length and a hash prefix.
- `hosts` (up to 10 plain host names), `var` and `cred_mode` are suggestions the human can edit. `var` must
  look like `MY_TOKEN` and may not be a name that changes how processes run (`PATH`, `LD_*`, ...).
- A request body with any of `value`, `secret`, `token`, `password`, `username`, `credential` is refused
  (400): there is no way to send a secret through the client API, and no client endpoint accepts one.
- Config (validated at startup): `"credential_requests": {"enabled": true, "ttl_s": 900}`. `ttl_s` is 120 to
  3600 (default 900: finding a token takes longer than a tap). `enabled: false` refuses the mode (403).
  `GET /v1/status` shows `features.credential_requests`.
- Caps: at most 2 credential requests pending at once (403), counted in the general pending cap of 3 as
  well, and a denial starts the usual 60 s deny cooldown for that name.
- Result: `GET /v1/requests/<id>` returns `{"status": "approved", "stored": {"name", "op": "create", "item",
  "field"}}` once, then `{"status": "released"}`. A failure returns `status: failed` with
  `store failed: <ExceptionClassName>` and, when the backend gives one, its coarse class
  (`conflict`, `rate_limited`, ...). **Never exception text**, anywhere: not in the result, the approval page,
  history, the audit log or the broker log, because an exception could embed the value in a form no scrubber
  would catch. To investigate a failed store, reproduce it against the backend (for example with
  `asb store` of a throwaway value, or the backend's own tooling).

`--kind oauth2` asks the human to sign in at an OAuth provider instead of typing a value: see
[Signing in with OAuth](#signing-in-with-oauth-the-human-signs-in-on-the-approval-page).

### Replacing the value of an existing credential

A token that expired, was revoked or was rotated cannot be fixed by the agent: `asb update` needs the new value
on stdin and the agent has none. `asb request-credential NAME --replace --for "..." [--var VAR]` asks the human
for it, the same way as for a new credential:

    {"mode": "credential", "names": ["NAME"], "replace": true, "purpose": "...", "var": "MY_TOKEN"}

- The credential must exist, must not be internal, and must not be an SSH key (400, the same "unknown secret
  name" as `update`). A request without `replace` for an existing name is still refused, with a hint to both.
- The body takes only `purpose` and `var`. `kind`, `hosts` and `cred_mode` are refused (400): the hosts, the
  mapping and the approval policy are not touched, so a replacement cannot widen where a credential may be
  sent. `var` is required when the credential has several variables, as for `update`; the item, field and key
  the value goes to come from the credential's own metadata, never from the request.
- Same rules as `update`: always a human decision, never auto-approved, never covered by Always, a timed grant,
  an `auto_approve` rule or an SSH rule (the checks above apply unchanged), always HIGH by code with no model
  call. The old value is kept in the item's `previous_value` field.
- The card says **Replacement value requested** and names the credential and variable. The entry page
  (`/credential/<id>`) has one `type=password` field and Replace value / Deny; a name, hosts, mode or variable
  posted to it anyway is ignored.
- Nothing is written if, when the human submits, the credential is gone or maps the variable somewhere else
  than the card showed (the request fails: ask again).
- Result: `{"status": "approved", "stored": {"name", "op": "replace", "item", "field"}}`; `asb` prints
  `replaced: NAME`. Audit: `requested` carries `replace: true` and `var`; `credential_provided` and `stored`
  (`op: replace`) record names and the value size only, never the value or the purpose.

### Proposing a WebSocket setup

A credential opens WebSocket sessions only with a `ws` setting
([WebSocket sessions](#websocket-sessions-the-broker-holds-the-connection)). The agent may **propose** one;
only the human's decision on the approval page applies it.

    asb request-credential NAME --kind token --host H --for "..." --ws home-assistant|FILE   # with a new credential
    asb request-credential NAME --ws home-assistant|FILE|off --for "..."                    # for an existing one

`home-assistant` is the preset (`{"handshake": "home-assistant"}`); FILE holds the whole `ws` object; `off`
(JSON `null`) removes it. Request bodies: `"ws": <object or "home-assistant">` on a new-credential request, and
`{"mode": "credential", "names": [NAME], "ws_change": true, "ws": <object, "home-assistant" or null>,
"purpose": "..."}` for an existing credential.

- **Validated before anyone is asked**, by the catalog's own rules (`wssessions.parse_cred_config` and
  `Broker._entry`): a setup the loader would reject is refused (400) with its fixed message. At most 4096
  characters of JSON. A setup needs allowed hosts and is refused for an SSH key or the broker's own key.
  Proposing the setup a credential already has is refused.
- **With a new credential**, the entry page shows the setup and its blocked message types and has an
  "Also allow WebSocket sessions" box that **starts unticked**: without the tick the credential is stored
  without `ws`. With it, the dry run of the new metadata includes `ws`, so a setup naming a variable the
  human renamed on the form is caught there (422, nothing stored).
- **For an existing credential** it is its own card ("WebSocket setup change requested [HIGH]"): the page
  shows the setup now and proposed, the purpose as the agent's unverified claim, and **Apply this setup** /
  **Deny**; there is nothing to type. It takes only `purpose` and `ws` (`kind`, `hosts`, `cred_mode`, `var` or
  `replace` are refused). Applying goes through the Credentials editor's save (`set_credential_meta`, so the
  same validator and the `credential_changed` event with its `ws_enabled`/`ws_changed` label); it runs only
  if the credential's `ws` is still what the page showed as "now", and fails the request otherwise. `asb`
  prints `ws updated: NAME`.
- Like every credential request: always high, never auto-approved, decided only on the approval page. A
  setup that blocks no message types and has no `allow_send` is shown in red; one with `allow_send` lists the allowed types. The audit log records only whether a setup was
  proposed (`ws_proposed`), the change's direction (`ws_change`: `on`/`off`) and whether the new credential
  got it (`credential_provided.ws`), never the setup's text.

### What the human sees and does

The card (dashboard, and the approval link the notification opens) shows the name, kind, purpose and the
suggestions, and a **Review and enter value** button and **Deny**. The button opens `/credential/<id>`,
a form with the name, allowed hosts, mode, variable name and the secret: one `type=password` field for a
token, or a plain text username plus a `type=password` password for a login (the username is cleared on a form error, like the secrets). Each secret box has a **Show** button that switches it to plain text while you type, so you can check what you pasted (only in the browser; nothing is sent until you submit, and it switches back on submit). It is a separate page because the dashboard refreshes itself
and must never hold a half-typed secret. **Store credential** posts to `/credential` on the approval
listener only, with the per-user CSRF token and the same-origin check.

- Hosts are required in http mode, so a token can only be sent where you intend. Env mode may have none, but
  only if you tick "No host restriction" (such a credential can never be used by `asb http`).
- A problem (bad name, existing name, missing host, dangerous variable, empty secret) re-renders the page
  with the error (422) and **every field except the secret**; the request stays pending and nothing is stored.
- The form claims the request once. A second or concurrent submit finds it handled; exactly one vault write
  happens.
- After a valid submit the page waits briefly for the vault write and says Stored, or Not stored with the
  failure class. A failed write ends the request: ask the agent to request again.

### What is stored

One backend `put(create=True)` with the value and the broker metadata together (the same atomic create
`asb store` uses), then the live catalog entry: item = name, `approval: prompt`, `allowed_hosts` as confirmed,
`created: {by, at}`. A **token** is a Secure Note (field `notes`) with one variable (default `NAME_TOKEN`).
A **login** is a Secure Note holding `{"username": ..., "password": ...}` as JSON, exposed as two variables by
`key`: `NAME_USERNAME` and `NAME_PASSWORD` (`--var PORTAL` makes the prefix `PORTAL_`). The metadata is
validated exactly as the catalog will read it back before anything is written. It works on every backend
(Bitwarden, local, file); a backend that refuses the create fails the request with the class only.

### Invariants (tests/test_credential_request.py)

- Always HIGH by code (`assessed` reason: credential requests always need a human to supply the value). No
  model call: there is no value at request time and the purpose is untrusted. Never auto-approved: not by
  `approval: allow`, Always, timed grants or SSH rules; the card has none of those controls, and
  `decide_via` refuses an approve without the human's validated entry (400, nothing claimed) and refuses
  an approve from every token channel (push, Home Assistant, Telegram), which may deny. The notification carries only
  `Credential requested: NAME`, with **Open to enter value** and Deny.
- The value is held in memory from the form post until the vault write finished. It is never in the audit log,
  history, request details, notifications, results, HTML, redirects, URLs or logs.
- Audit: `requested` (mode, kind, suggested hosts, purpose length and hash), `assessed`, `notified`,
  `decided`, `credential_provided` (kind, hosts, variable names, which fields the human edited, value size),
  `stored` (names only) and `approved`/`denied`/`expired`/`failed`; `credential_refused` for a refused form
  (a problem count). The agent's `asb audit` sees `requested` (name, mode, kind), `stored` and the outcome;
  `credential_provided` and `credential_refused` are hidden approver activity.
  History shows the request, follows a rename, and the detail view says the purpose is not retained.

## Root commands (request mode `sudo`, proposal: docs/proposals/root-exec.md)

A helper running as root on the agent's machine asks the broker before it runs a command as root.
The request names no credential and the approved answer carries no value: the human's decision is
the whole result.

- Request: `POST /v1/requests` `{"mode": "sudo", "argv": ["/usr/bin/systemctl", "restart", "nginx"],
  "cwd": "/home/ryan", "user": "root", "invoker": "ryan", "source": "..."}`. `argv` is 1 to 64 strings
  (each at most 4096 characters, 16384 in total; control characters other than tab and newline and
  hidden characters are refused, 400). `user` is `root` (the only value in v1). `cwd` is an absolute
  path. `invoker` is the local user who asked, shown as unverified. `names` must be absent or empty.
- Off by default. `"sudo": {"enabled": true, "clients": ["c-1a2b3c4d"], "ttl_s": 300,
  "max_pending_per_client": 3, "timed_grants": true}` (validated at startup). Only the client ids listed may ask
  (others get 403). `ttl_s` is 60 to 900. `GET /v1/status` shows `features.sudo`.
- Always HIGH by code with no model call. Never auto-approved by policy: `approval: allow`, Always, credential timed
  grants, SSH rules, `auto_modes` and YOLO mode cannot reach it, and a form post asking for one is refused (400) and
  claims nothing. No notification button can approve it (web push, Home Assistant and Telegram carry Deny and
  More options; the notification carries the command and a link), and only the approval page or an approver app
  approves. The card shows the command
  shell-quoted, with every non-ASCII character as `<U+XXXX>`.
- Timed approval for root ("root grant"). Where `timed_grants.enabled` and `sudo.timed_grants` (default true) are on,
  `timed_grants.kinds` lists `root` (it does by default) and `timed_grants.max_risk` is `high` (the default: a root
  command is always rated high, so any lower cap offers none), the card and the approver apps (API level 4, action `grant:risk:<minutes>`; level 3, `grant:root:<minutes>`) offer, besides Approve once, "Approve
  every root command from this machine for N min" with the same duration chips as any timed approval (the approver's
  last duration is remembered for all of them). It is never the default pick: Approve once is, and the Covers chip
  "Every root command" must be picked, with a warning, before the button shows (the apps ask the `grant_confirm`
  question). The card, the apps (`grant_labels.root`) and the `grant_created` record (`grant_covers`, with the
  deadline and the client id) say the scope: every root command from that machine, whatever the command, until it
  expires. The machine is named by the machine list's name and its address (else the address), then the enrolled
  client it asks through: "every root command from nas (10.0.1.20); client root-helper". The apps send one
  `confirmed: true` for the review's question and the grant's, which they ask together in one dialog; the broker
  cannot tell which questions an app showed (as for `any`).
  - A root grant is its own kind (`root`, mode `sudo`). It names no credential, is pinned to the requesting enrolled
    client (the machine's sudo client, through its root helper) and covers only root commands from that client. It
    never covers another machine or any other kind of request, and no credential grant, Always or rule covers a root
    command. It is never for "any client" and never for the shared key.
  - Each root command it approves is recorded: `grant_used` carries `grant_kind: "root"`, the grant id and `command`,
    the exact command line (shell-quoted, tab and newline shown as `<U+0009>`/`<U+000A>`; clipped to 4096 characters,
    with `command_chars`, `command_sha256` of the whole line and `command_clipped` when it was cut), besides the
    `argv` words every sudo event carries; then `approved` with `via: "policy"`. The request details (the history
    pop-over, `request_details`) keep the whole command for every root command.
  - It expires at its deadline (at most 60 minutes, `timed_grants.max_minutes`), and can be revoked on the Policies
    page like any grant (one, or all). It also ends, for good, as soon as its client may no longer have one: the client
    revoked, set to never auto-approve or taken off `sudo.clients`, or `sudo.enabled`, `sudo.timed_grants` or
    `timed_grants.enabled` off, or `root` dropped from `timed_grants.kinds`, or `timed_grants.max_risk` below `high`
    (checked at startup, on every root command, when the Policies page lists grants and every 15 seconds). Each is
    audited `grant_revoked` with `revoked_by: "broker"` and the `reason`; turning the setting back on never revives
    it.
- Result: `GET /v1/requests/<id>` returns `{"status": "approved", "approved": true}` once, then
  `{"status": "released"}`; denial and expiry are final, as for every mode.
- Audit: `requested` carries `argv` (first 50 words, each clipped to 300), `argc`, `cwd`, `target_user`
  and `invoker`; no environment is ever sent or logged. History shows the mode as "root command".
- Following a request from the agent's own client (`ticket`). The helper asks with its own key, so the agent's
  `asb audit` would never see the request. `asb sudo` therefore first calls `POST /v1/sudo/ticket` (body `{}`) with
  the agent's key and gets `{"ticket": "...", "expires_in": 600}`; it passes the ticket to the helper
  (`asb-root-exec --ticket T -- CMD...`, only when the helper's `--version` says `(tickets)`), which sends it as
  `"ticket"` in the request. The broker spends the ticket (single use, 10 minutes, at most 256 outstanding) and stamps
  every audit event of that request, and a `rejected` event for it, with the agent's client id, so the agent sees
  `requested`, `rejected` (with the reason), `approved`, `denied`, `expired` and `delivered` in `asb audit`. A ticket
  decides nothing: it cannot create, read or answer a request, and an unknown, malformed or expired one is ignored (the
  request goes ahead without a follower). Tickets need `sudo.enabled` and an enrolled client (403 otherwise); the
  agent's own client should not be on `sudo.clients`.
- A refusal names the requesting client: `this client (NAME, c-1a2b3c4d) may not make sudo requests: an admin can add
  its id to sudo.clients in the broker config`. It never shows the list.

## Remote commands (request mode `exec`)

`asb ssh-agent` signs a login without knowing what the session will do, so every login is a tap and none can be
auto-approved safely. Remote exec turns that into text the broker can read: the agent asks the broker to run **one
command or one script** on a host, the broker (which already holds the key) connects, runs exactly that and returns the
output. The human, the risk model and the auto-approve rules all see the command before anything runs, the same way they
see an HTTP request, so low-risk commands can be approved by rule. Design: `docs/superpowers/specs/2026-11-19-remote-exec-design.md`.

Not covered (these stay on `asb ssh-agent`, always asking a human): interactive sessions or a TTY, `scp`/`rsync`/`sftp`,
git over ssh, port or agent forwarding, jump hosts. Output is returned when the command finishes (no streaming).

- Request: `POST /v1/requests`

      {"mode": "exec", "names": ["agent-ssh"], "host": "nas.example.com", "user": "ryan", "port": 22,
       "command": "systemctl status nginx", "timeout_s": 60, "source": "..."}

  or `"script": {"text": "...", "interpreter": "sh"}` instead of `command` (exactly one; `interpreter` is `sh` or `bash`).
  `names` is exactly one SSH key credential. Nothing else is accepted (an unknown field is 400): the request cannot choose
  SSH options, a proxy, a forward, an environment or a key. `command` is at most 4096 characters, `script` at most 32 KiB;
  control characters other than tab and newline and hidden characters (bidi, zero-width, ...) are refused (400); a command
  may not start with `-`. `user` is a plain account name (not starting with `-`), `port` defaults to 22, `timeout_s`
  to 60 (at most `exec.max_seconds`).
- **A host the key pins** has a `known_hosts` line for that name and port (`[host]:2222` for a non-default port) **and**, when
  the key has an `ssh_hosts.allowed_hosts` list, is **named** on it (a `SHA256:` fingerprint entry is not enough: the broker
  needs a name to connect to). A key with no `allowed_hosts` list restricts no host: a pinned line is all it takes. The list
  is host validation, not approval policy. It is lower-cased and compared exactly: a trailing dot, an IP spelled another way (`127.1`) or any other spelling
  is a different host. One function (`execprobe.host_allowed`) decides "allowed" for intake, classification and the run.
  The connection uses `StrictHostKeyChecking=yes` against only the pinned lines.
- **A host or port the key does not pin, or whose key changed, is not refused: it goes to a human** (see "Unpinned and
  changed hosts" below). `exec_host_refused` is no longer emitted.

### Unpinned and changed hosts

**The request exists first; the host key is read in the background.** `POST /v1/requests` creates the request and returns at
once, the same answer and the same time whatever the host does (no probe runs on the request thread). A background check then
reads the server's host key (an SSH handshake, no authentication, no command; the OpenSSH `ssh-keyscan` from `exec.ssh_path`)
and compares it with what the key pins. Until it is done the request is `checking` for the agent and nobody sees a card or
gets a notification; a decision sent for it is 400 and claims nothing. It counts against `exec.max_pending_per_client`.
When the check finishes there are four states (or the server could not be reached: below):

- `pinned`: a line pins this name and port, the key is on it and the name is allowed. An ordinary request (the rest of this
  section: rules, `approval: allow` and the risk rating work as before).
- `new`: no pinned line for this name and port (or a line whose name is not on a set `allowed_hosts`), and the key matches nothing
  pinned for this name on another port. A key pinned only under a **different** name does not make the host pinned: it
  still asks, because `allowed_hosts` and exec rules are name-based and a new name is a policy change. The card then says
  "**192.168.1.5** is the same server as **nas.lan** (same host key)" instead of "First time seeing this key", and offers
  "Approve and remember 192.168.1.5 as another name for nas.lan". A key the server directory has a name for (see Server
  names) is shown the same way, marked as a label this key has not pinned. Audited in `exec_host_checked` as
  `same_server` / `same_server_pinned`.
- `same_key_elsewhere`: no line for this port, but the presented key is pinned for the **same name** on another port; the card
  says "same key as nas:22".
- `changed`: a line pins this name and port and none of the keys the server presents is on it. This is also what a
  man-in-the-middle looks like; it is what a rekeyed or reinstalled server looks like too.

#### A server that cannot be reached is answered, never prompted

If the check **fails** (probe label `unreachable`, `not_ssh`, `timeout`, `refused_destination` which also covers
`exec.probe_allow_cidrs`, `rate_limited`, `ssh_unavailable`), for a pinned host or not, nobody is asked, not even to deny:
no card, no notification, no denial and no denial cooldown. The agent's next poll gets the answer directly (below). A pinned
request is rated, rule-approved or sent to the human only after its check shows the pinned key; if the check finds a
different key it becomes the red `changed` card instead (a changed key is a trust question, never "unreachable").

**Auth pre-check** (pinned hosts, `exec.auth_precheck`, default on). Before the request is rated or shown, the broker asks
the server whether it accepts this key for this account, without logging in: it runs the same `ssh` (same fixed options,
the pinned `known_hosts` line, the validated address) through a private agent that lists the key's **public** half and
refuses every sign request. OpenSSH first offers the key without a signature (RFC 4252, section 7); the server answers
PK_OK only for an authorized key, and only then does `ssh` ask the agent to sign. A sign request means `accepted` (the
agent refuses it: it holds no private key, no signature exists, nothing logs in or runs); "Permission denied" with no sign
request means `rejected`, answered `account_rejected` before anyone is asked; anything else is `unknown` and the human is
asked as before. The request stays `checking` until this is done (nothing is shown or can be decided before). It runs
`ssh -N` (never a session or command), its stderr is capped at 16 KiB, and its agent socket is made 0600 inside a fresh
0700 directory. Each uncached check is one failed publickey attempt in the server's log (it counts toward `MaxAuthTries`
and fail2ban), so results are cached per host key, port, account and key (accepted 10 minutes, rejected 1 minute), at most
5 uncached checks run per server per 10 minutes (past that the human is asked as before, so an agent cannot cycle account
names against a server) and they count against the client's probe budget (checked first, so a client past its own
limit spends nothing of the server's). A login refused after approval
(`account_refused`) updates the cache too. OpenSSH 9.8 and later penalize a source address for a few seconds after an
authentication failure (`PerSourcePenalties`), so for a short time after a `rejected` check that server may refuse the
broker's next connection: a pre-check then says `unknown` (the human is asked), and a run approved in that window ends
`unreachable` (`no_answer`, after approval). Add the broker's address to the server's `PerSourcePenaltyExemptList`, or
set `exec.auth_precheck: false`, if that matters.

**The answer.** The request ends `released`, like any run, with `exit_code: null`, `label: "unreachable"` (so an older
client prints `exec failed: unreachable` and exits 3) and:

    "unreachable": {"stage": "before_approval", "reason": "no_answer", "host": "nas.lan", "port": 22,
                    "account": "ryan", "hint": "The broker could not reach this server. If your machine can reach it,
                    connect from there with: asb ssh-agent -- ssh ryan@nas.lan"}

| `reason` | When |
|---|---|
| `no_answer` | DNS failure, connection refused or timed out, the port does not speak SSH, the probe timed out |
| `not_allowed` | the destination guard or `exec.probe_allow_cidrs` refused the address |
| `rate_limited` | the probe limits below |
| `account_rejected` | the auth pre-check: the server does not accept this key for this account |
| `ssh_unavailable` | the broker cannot run `ssh` / `ssh-keyscan` (misconfigured) |
| `account_refused` | after approval only: the key was accepted but the login refused (locked or expired account, PAM, `AllowUsers`, `MaxSessions`) |
| `host_key_changed` | after approval only: the key changed between the card and the connection (fails closed) |

The hint names the command form, never what `ssh_hosts` allows; for a key with `ssh_agent: off` it says the key is
exec-only instead. A failure that only shows once the approved run connects (the server stopped answering, the login was
refused, the key changed, no `ssh`) ends the same way with `"stage": "after_approval"`: not a denial, no cooldown, the
approver is not asked again and gets no second notification; History shows "could not reach the server: REASON" on the
approved row. Command failures (`timeout`, `output_cap`, `internal`) keep their label as before. `asb exec` prints the
reason and the hint and exits 10 (`docs/cli.md`).

Audit (all hidden from the agent audit API; the client already has the reason class): `exec_unreachable` (`stage`,
`reason`, the probe or run label, `auth_precheck`, host, port, account, `latency_ms`), `exec_auth_precheck` (host key,
account, `accepted|rejected|unknown`, a fixed detail word, cached or not) and `exec_probe_burst` (more than 10 unreachable
answers in a minute from one client, once per burst; the client's row on the Clients tab says "exec probe burst"
for a day, until the broker restarts). History leaves requests that never reached the human out of its
list unless "show requests that never reached you" is ticked (or the `unreachable` outcome is chosen).

The three non-pinned states are **always a human decision**, rated high by code: no auto-approve rule (config or stored),
`approval: allow`, grant, Always or SSH-rule chip is consulted, a decision carrying one is 400 and claims nothing, a
notification offers no main button (host and port are in the notification, never a fingerprint; Deny and More options
only), and every token channel (push, Home Assistant, Telegram) is refused an approve (it may deny). The card shows host, port, the SHA-256 fingerprint and the command, "First time seeing this
key. Compare the fingerprint with the host before approving." (trust on first use), and for `changed` a large red banner with
the presented and the pinned fingerprints and the man-in-the-middle caution above the command. Buttons:

- **Approve once**: connect using exactly the key shown, save nothing.
- **Approve and remember** (`new`, `same_key_elsewhere`): also write the pinned line (`name` or `[name]:port`) and, when it is
  missing **and the key already has an `allowed_hosts` list**, the name to it, in the key's `ssh_hosts` metadata (the same
  path as the Policies editor; vault first; never duplicated; revocable there). A key with no list gets only the `known_hosts`
  line: remember never creates a list, because that would start restricting the key's ordinary ssh signing to the listed
  hosts. Always offered unless the vault cannot write metadata or the lists are full (the card then says why).
  It also names the server in the server directory: the host name under the key the probe saw, with the address the
  broker connected to (`server_name_saved` / `server_name_added`, `source: exec`). A replace moves that name to the new key.
- **Approve and replace the pinned key** (`changed` only, instead of remember): needs an extra tick, replaces the old line
  for that name and port in place (other names on a shared line stay) and audits both fingerprints. It never adds the
  host to `allowed_hosts` (a changed host is allowed already); if the list was edited between the card and the click so that the
  host is no longer on it, the decision is refused (400) and nothing is written.

The connection that runs the command pins the key on the card: the runner is given one `known_hosts` line for that request
and nothing from the catalog, connects to an address the destination guard validates **again** at run time
(`-o HostName=IP` with `HostKeyAlias` spelled `name` or `[name]:port`, since ssh's alias does not add the port), and a server
whose key changed since the card fails closed: the request ends `unreachable` with `stage: after_approval` and reason
`host_key_changed` (`not_allowed` or `no_answer` when the guard now refuses the name).

**Probe limits.** An enrolled client can make the broker open a connection to a host and port it names, so: only clients in
`exec.clients`, only for an SSH key it may use; the destination goes through the destination guard first (loopback, link-local,
metadata names, the broker's own addresses, IPv4-mapped and similar forms, every address a name resolves to, and
`destination_deny_cidrs`), the name is resolved once and the probe connects to the validated address; optionally
**`exec.probe_allow_cidrs`** (a list of CIDRs, unset by default: today's behavior) refuses the probe when ANY resolved address,
or any IPv4 address an IPv6 form embeds, is outside it (shown to the human as "That destination is not allowed."); a short
timeout; one result cached 30 s (5 s for a failure) per host and port with concurrent requests sharing one probe; a per-client
and an overall rate limit (`exec.probe_per_client`, default 30 a minute, `exec.probe_overall`, default 120); one 8 s deadline
covers the connection and the banner however slowly a server drips, at most 3 addresses of a name are tried, one client may
have at most 4 probes running or waiting, and a caller waiting on another's probe gives up after 25 s (all shown as a
`rate_limited` card). The banner and everything but the public keys are dropped. **Cost for pinned hosts:** every exec request
probes (cached 30 s): one banner connection plus `ssh-keyscan` (one connection per key type), so the target sees a few extra
pre-auth connections, plus the auth pre-check (cached) for a pinned host; a pinned host that is down, that resolves to a
loopback, link-local, own or denied address, or a `ssh_path` without `ssh-keyscan` is answered `unreachable` before anyone
is asked. The label of a failure is in the hidden
`exec_probe` event, and `exec_host_checked` records the outcome (state and fingerprints, or the failure label) once the check is done.

**What the agent can and cannot learn.** By design (so that an unreachable server never interrupts the human) an exec
client learns, for any host and port it names, the reason class of a failure: it does not answer, the broker may not connect
there, or this key is not accepted for that account. That is a rate-limited reachability check from the broker's network, the
same few classes `asb ssh-agent` would show from the client's own machine. It is bounded by `exec.clients`, the destination
guard (and `exec.probe_allow_cidrs`: set it to the home networks to keep the check inside them), the probe rate limits, the
per-server pre-check limit, and the audited `exec_probe_burst`. The agent never sees a fingerprint, a banner, an address or
any probe or `ssh` text. `ssh_path` must also hold `ssh-keyscan`.

Rules: `host` may be a name or a list of up to 20 names and `port` a number or a list of up to 20 (every combination listed
matches; one entry behaves exactly as the single value, and is stored as the bare value). The Policies form takes
comma-separated lists. A listed host that the key does not pin still goes to a human, as above.

- Off by default. `"exec": {"enabled": true, "clients": ["c-1a2b3c4d"], "max_concurrent": 4, "max_output_bytes": 262144,
  "max_seconds": 600, "max_pending_per_client": 3, "readonly": [...], "ssh_path": null, "probe_per_client": 30,
  "probe_overall": 120, "probe_allow_cidrs": null, "auth_precheck": true, "ttl_s": 900}` (validated at startup). Only the
  listed client ids may ask (others get 403). `GET /v1/status` shows `features.exec`.
  `ttl_s` (60 to 3600, default 900) is how long a remote command waits for the human, instead of the top-level
  `ttl_seconds` every other kind of request uses (root commands have `sudo.ttl_s`). The request's `expires_in` says it
  and `asb exec` waits that long (plus 15 s), so it does not give up earlier. Only remote commands wait longer: an SSH
  login (`ssh_sign`) cannot use more time, because the SSH server drops a login that is not finished within its own
  `LoginGraceTime` (2 minutes by default), and other kinds keep the operator's `ttl_seconds`.
  `max_concurrent` bounds how many ssh runs go at once (the rest wait for a slot). `ssh_path` is a directory holding
  `ssh`, `ssh-agent`, `ssh-add` and `ssh-keyscan` (default: the `PATH`; the container image installs `openssh-client`); tests point it at stubs.

### How a command is rated

1. **Simple command.** The text parses under a deliberately small grammar: words separated by spaces, single quotes
   literal, double quotes with no `$`, backtick or backslash inside, and none of `; & | < > ( ) $ ` backtick `\` newline
   `* ? [ ] { } ~ ! #` (or a tab) outside quotes; a leading `NAME=value` is not simple. A backslash, a newline or a `!` in
   **any** word (even quoted) makes the command not simple too: the login shell on the target is not ours to know, and fish
   reads a backslash inside single quotes, and csh/tcsh a newline or `!`, differently from POSIX sh. Such a command is never
   low, never matched by a rule, and is sent byte for byte for the model and the human to judge. The result is an argv.
2. **Deterministic low.** A simple command whose program (a bare name, or an absolute path in `/bin`, `/usr/bin`, `/sbin`,
   `/usr/sbin`, `/usr/local/bin`) is on the built-in read-only table, with its subcommand and flags inside that entry's
   allowed set, is **low** with no model call. Built in: `systemctl status|is-active|is-enabled|is-failed|list-units|
   list-unit-files|list-timers` (flags: `--no-pager`, `--all`, `--failed`, `--no-legend`, `--type=`, `--state=`, `--lines=N` with N at most 50; never `--full`, `-l` or `-n`, which print untruncated command lines or many journal lines), `docker ps|images|version` (`docker ps` without `--no-trunc`), `df`, `uptime`, `free`, `uname`, `hostname` (no new name),
   `date` (a `+FORMAT` only, never a time to set), `ls`, `ps` (only `ps`, or `-o`/`-eo` with the columns `pid`, `ppid`, `comm`, `etime`, `stat`, `%cpu`, `%mem`, `user`; never `aux`, `-ef` or a column that prints arguments, which often hold passwords), `ip addr|address|route|link` (show
   only), `ss`, `zpool list|status`, `zfs list`. Left **off** on purpose, so the model rates them: file readers (`cat`,
   `head`, `tail`, `grep`), and anything that prints environment, configuration or application output that often holds
   secrets (`docker inspect`, `docker info`, `docker logs`, `systemctl show`, `journalctl`, `ps` with `e`, `aux`, `-ef` or an arguments column).
   The owner extends the table with `exec.readonly`: each entry is a program, up to two subcommand words, then **the flags
   the owner allows** (`"smartctl -a --health"`); any other argument starting with `-` is not low. Entries come from
   the configuration and from agent proposals the human applied ([Policy proposals](#policy-proposals-rules-read-only-commands-and-guidance)),
   which are stored in `exec_readonly.json` beside the audit log, apply at once and are listed with **Remove** on every
   SSH key's Policies page ("Read-only commands (every SSH key)").
3. **Everything else** (not simple, not on the table, or a script) goes to the risk model with the credential's guidance,
   exactly as an env or http request does; the model sees the text as untrusted data with obvious secrets
   (`password=...`, `Bearer ...`, long opaque strings) replaced and non-ASCII shown as `<U+XXXX>`. No verdict means high. A
   script or a non-simple command is never rated low by the table; only the model can lower it.
4. **The text that runs is the text that was classified.** A simple command is rebuilt from its parsed argv with shell quoting
   and that string is what the remote shell receives; a non-simple command is sent byte for byte; a script is sent on stdin
   to `<interpreter> -s`, byte for byte, with its SHA-256 on the card and in the audit event.

### Approval

The normal policy chain: the client may use the credential, `approval: allow` plus the risk ceiling (for an SSH key this also
needs `"auto_modes": ["ssh_sign", "exec"]` in the key's metadata, since a key defaults to `["ssh_sign"]`), auto-approve rules,
otherwise a human. **There is no Always for `exec`** (it would allow any command on the key for good, the agent-signing
problem again): lasting permission is a rule, which is specific. A form post asking for one is refused (400) and claims nothing.

**Timed grants for `exec`** ("Standing approvals" above) are offered only on a command to a **pinned** host whose check
has finished and which has a rating. Every kind is pinned to the server's host key fingerprint (the one the probe saw
match the pin) and the login account, never a host name: another server, account or key asks again (`grant_skipped`,
`reason: target`). A grant made on `nas.lan` therefore also covers `192.168.1.5` once that name is pinned to the same key,
and covers nothing after a rekey, even under the same name, until a new grant is made. A host whose key is new or changed asks again (its card offers no grant; a grant asked for on one is
refused with 400 and claims nothing). **Up to this rating** (`risk`) covers commands and SSH logins on that server as
that account rated at or below this one; **Everything** (`any`) covers any command on that server and SSH logins to
it, at any rating, so a grant made there covers anything on that host for its duration: choose it only for a server
you would approve anything on anyway. Either can be an **Always**, pinned the same way. An unrated command is offered
`any` only. Each command is still audited with its full command (`grant_used.command`, or a script's hash). Older
`exact` and `host` grants keep working until they expire. Token channels (push, Home
Assistant, Telegram) create only the quick timed grant ("Allow for N min", `risk` at this
rating), and only on a short command shown whole on a settled host with no machine warning. `grant_created` carries `grant_kind`, `grant_target` (fingerprint and account)
and `grant_max_risk`; grants are listed and revoked on the key's Policies page and the Clients tab ("remote commands with
this credential on ryan@nas rated medium or lower").

The card shows host, account, the command shell-quoted with every non-ASCII character as `<U+XXXX>` (or
the script in full with its hash) and why it was rated as it was; notification buttons follow the usual action policy, and the
notification carries host, account, a clipped command and a link, never a script body or output.

### Auto-approve rules for `exec`

`{"name", "mode": "exec", "secret", "host", "account", "port": 22, "argv": [...], "clients": [...]}`: it approves a request when the
command is **simple**, the host, port (default 22) and account are exactly the rule's, the client matches (the legacy key never does), and the rule's `argv`
is a prefix of the parsed argv (`["systemctl", "status"]` allows `systemctl status nginx`, and also flags that follow: list as
many words as the command needs to be specific). A script, or a command with shell syntax, never matches; a rule on one key never
approves another; a rule for port 22 never approves port 2222. They live in the same two places as http rules:
in the configuration (`auto_approve`, `secret` names one key, `secrets` is not allowed) and, for one key, on its **Policies** page
(stored in the key's `auto_rules`, with the confirmation tick and an optional expiry; an SSH key holds only `exec` rules).
A rule can instead pin one script: `script_sha256` (and `interpreter`, `sh` by default or `bash`) in place of `argv`
approves only an `asb exec --script` whose exact text has that SHA-256, as the card shows it (see
[Pinning a script](#pinning-a-script-script_sha256)); it never matches a command, and a command rule never matches a script.
A malformed stored rule makes the credential invalid, naming the field. Rule words must be plain ASCII (no hidden or
look-alike characters). Requests that were approved by a rule count against `max_pending_per_client` until they finish running.
At start-up the broker ends any ssh-agent a crashed run left behind and removes its directory (`exec/x-*`).

### Running it

On its own thread after approval: the agent polls `GET /v1/requests/<id>?wait=S` and sees `{"status": "running"}`, then once
`{"status": "released", "exit_code": 0, "stdout": "...", "stderr": "...", "truncated": false, "label": null}` (then
`{"status": "released"}`). While the host check runs the status is `checking`. On a broker-side failure `exit_code` is `null`
and `label` is one of `timeout`, `output_cap`, `internal`, or `unreachable` with the `unreachable` object above (`host_not_pinned`
and the run labels `connect_failed`, `auth_failed`, `host_key_mismatch` and `ssh_unavailable` are what an older broker sent;
a closed set, never exception or `ssh` text). Denial and expiry are final as for every mode.

Per call the broker makes a private directory (0700, `exec/` beside the audit log), writes a `known_hosts` file generated from
the key's pinned lines for that host only, starts a private `ssh-agent` serving one socket, loads the key with `ssh-add -` from a
**pipe** (never argv, an environment variable or a file) and runs `ssh` with a fixed option list: `-F /dev/null`,
`BatchMode=yes`, `StrictHostKeyChecking=yes`, `UserKnownHostsFile=<generated>`, `GlobalKnownHostsFile=/dev/null`,
`VerifyHostKeyDNS=no`, `CheckHostIP=no`, `UpdateHostKeys=no`, `PreferredAuthentications=publickey`, `ForwardAgent=no`,
`ForwardX11=no`, `ClearAllForwardings=yes`, `RequestTTY=no`, `ControlMaster=no`, `ControlPath=none`, `ProxyCommand=none`,
`ProxyJump=none`, `PermitLocalCommand=no`, `ConnectTimeout=10`, `ServerAliveInterval=15`, `IdentityFile=/dev/null` (OpenSSH
takes `~` from the passwd entry, so without it the broker user's own `~/.ssh` keys would also be offered) and a minimal
environment (a `PATH` and an empty `HOME`). A command's first word that starts with `-`, and any word starting with `=` or
`%`, is sent single-quoted. The request supplies only the login name after `-l`, the port after `-p`, and, after `--`, the host
and the command, so none of them can be read as an option. (`IdentitiesOnly=yes` is deliberately not set: with the private agent
as the only identity source it stops OpenSSH offering the agent's key.) The agent and the directory are removed in a `finally`.
Each stream is read with a byte cap (`max_output_bytes`); a stream over the cap kills the run: `output_cap`, `truncated: true`,
the first `max_output_bytes` kept. The process is killed at `timeout_s` (`timeout`). Output is decoded as UTF-8 with
replacement and masked with the credential-value masker (the private key, raw and in its encoded and per-line forms).
When ssh itself fails (exit 255 with its own error text) the run is reported by label and ssh's words are dropped; a remote
command that exits 255 on its own is returned as exit status 255.

### Closing the agent-signing path: `ssh_agent`

Key metadata `ssh_agent`: `"allow"` (the default: today's behavior), `"ask"` (every `ssh_sign` for the key goes to a human;
no timed grant, Always, SSH host rule, configuration rule or `approval: allow` is used or offered, and a form post for one is
refused) or `"off"` (`ssh_sign` for the key is refused, 403, `ssh signing is turned off for this key`, audited as
`ssh_sign_refused` with `reason: ssh_agent_off`, before any host policy). Set it per key in the credential editor (the Approval
section of an SSH key) once a host works through `asb exec`; making it more open than before needs the editor's confirmation
tick. It exists so the exec vetting cannot be walked around; `exec` on the same key is unaffected by either value.

### Audit and history

`requested` carries `host`, `account`, `port`, `timeout_s` and, for a command, `argv` (its first 50 words, each clipped to 300,
with obvious secrets such as `--password X`, `Authorization: Bearer X` and long opaque strings replaced by `<redacted>`, and
newlines shown as `<U+000A>`; the same scrub applies to the notification text, while the approval card shows the whole command), or
for a script only `script_len`, `script_digest` (SHA-256) and `interpreter`. For an unpinned or changed host it also carries `host_state`,
`presented_fp`, `pinned_fp` and `same_as` (public values, hidden from the agent's view like the rest). `exec_started` and
`exec_finished` (exit code, `stdout_bytes`, `stderr_bytes`, `duration_ms`, `truncated`, `label`), `exec_probe` (host, port,
`outcome`: `ok` with the `state`, or a failure label; `pinned`; never the banner), `exec_host_remembered` and
`exec_host_replaced` (host, port, `fingerprint`, `replaced_fingerprint`, approver, channel, whether anything changed) and
`exec_host_remember_failed` (a vault write failed: the old metadata is untouched and the command did not run) are hidden from
the agent audit API. Command output is never
in the audit log and never in a notification. History shows the mode as "remote command"; its pop-over shows the command or the
full script and the result (clipped, masked) from the short-lived request-details store, as for env scripts.

Tests: `tests/test_execmode.py` (grammar, table, config), `tests/test_exec_intake.py`, `tests/test_exec_rules.py`,
`tests/test_execprobe.py` and `tests/test_exec_unpinned.py` (unpinned hosts), `tests/test_execrun.py` (against stub `ssh`/`ssh-agent`/`ssh-add` in `tests/fake_ssh/`), `tests/test_ssh_agent_switch.py`, and
`tests/e2e_remote_exec/` (real OpenSSH and sshd: `run.sh` in a throwaway container, or `driver.py` where OpenSSH is installed).

## Plans (task-scoped grants for unattended jobs)

An unattended or long job (an overnight sync, a multi-step task while nobody is there to approve) can make
exactly the calls it declared up front, after a human approved the whole list once. The alternative is
one tap per call, or `approval: allow`, where the risk model is the only gate and the model reads text the
agent controls. A plan replaces that with a **deterministic match against a manifest a human read**. No
model is involved: not for the card, not for the match. Design and decisions:
[proposals/task-plans.md](proposals/task-plans.md). Commands: [cli.md](cli.md#plans-for-unattended-jobs).

    asb plan submit manifest.json          # waits for you; prints the plan id once approved
    asb http NAME POST URL ... --plan ID   # released with no prompt if it matches a rule
    asb plan status ID | list | close ID

Mental model: you approve a job's shopping list, with a stopwatch, on one machine.

### Plans and sessions

Both are time-boxed approvals bound to one client, with an absolute deadline, no renewal, memory only,
refused rather than prompted when a call is outside them, and both never follow a redirect. They differ in
what they approve: an **HTTP session** (above) is a standing permission for a set of hosts and methods
with a cookie jar and captured values, for login-style flows; a **plan** is an exact list of calls (host, method,
path, body shape, uses) for an unattended job, matched deterministically. They share the in-flight status
`running` (a running call is never pending: not listed, counted, decidable or expirable), the clock module
(`clock.py`), the Clients tab (Active plans, then Active sessions) and the exit codes: 7 ended, 8 refused by
the approved scope, and 9 retry later (plans). A plan with session steps is phase 2
([design](proposals/task-plans.md#2-relationship-to-sessions)); today a plan call that names a session is refused.

### The manifest

    {"v": 1, "task": "nightly finance sync", "description": "pull balances, post one note",
     "ttl_seconds": 28800,
     "rules": [
       {"secret": "monarch", "method": "POST", "host": "api.monarchmoney.com", "path_prefix": "/graphql/read",
        "max_uses": 50, "body": {"graphql": {"document": "query Accounts { accounts { id balance } }",
                                              "variables_keys": []}}},
       {"secret": "ledger", "method": "POST", "host": "ledger.example.com", "path_prefix": "/v1/notes",
        "max_uses": 5, "body": {"json": {"keys": ["text", "kind"], "pin": {"kind": "reconcile"}}}}]}

Rule keys: `secret`, `method` (uppercase), `host` (lowercase ASCII, one of the credential's
`allowed_hosts`), `path_prefix`, `max_uses`; optional `port` (default 443, or 80 for `http`), `scheme`
(`https`, or `http` only for a private IP address host), `query`, `body`. `sessions`, `window` and
`rules[].session` are recognized and refused ("not supported yet"). `task` (1-80 characters) and
`description` (0-400) are **untrusted text**: hidden and control characters are refused (the same checks as
credential-request purposes; the 400 names the class and offset, never the character), the card shows every
non-ASCII character as `<U+XXXX>` in a box marked "written by the agent, not verified, not used for any
decision", they never go into a notification, and the audit log keeps only their length and a hash prefix.
`ttl_seconds` defaults to `plans.default_minutes`; more than `plans.max_minutes` is a 400.

### The matcher

A call made with `--plan ID` is built once into a frozen request (placeholders substituted as in any http
call) and matched against the rules as sent. **Every** item must hold; any doubt or parse error is a
non-match, and that exact object is what is sent (the matcher runs again on the substituted request with
the filled header values treated as opaque).

- **Placeholders.** `{{...}}` in the URL (path, query or host) or in the body is refused. In a header it is
  allowed only if it is one of the rule's **own** credential's variables and is the **entire** value
  (optionally behind a scheme word such as `Bearer `). Nothing may survive substitution.
- **Host and URL.** One parse. Refused: userinfo, a fragment, a trailing dot, uppercase or non-ASCII
  characters in the host (checked before comparing; no silent lowercasing), characters parsers disagree on
  (backslash, spaces, control characters), an IP literal unless it is the rule's own host. Host and explicit
  port must equal the rule's. The rule host must be in the credential's `allowed_hosts` at submit **and at
  every use**. Scheme must equal the rule's; plain `http` only for a private/loopback/link-local IP literal
  (a name such as `.lan` is never "private" for plans). **Redirects are never followed**: the 3xx comes back
  masked, without `Set-Cookie`, and a follow-up is a new call that needs its own rule.
- **Downloads.** A matched call may be a download (`-o FILE`): the use and the in-flight slot are taken when the ticket
  is issued, kept until the stream ends and given back for a ticket that is never redeemed (see
  [Responses](#downloads-asb-http--o-file)). The frozen request is sent exactly as matched.
- **Method.** Exact and uppercase, one method per rule.
- **Path.** `path_prefix` is absolute, segment aligned (the path equals it or continues after a `/`), as
  sent. Refused: dot segments, an empty segment (`//`), `;`, backslash, any control character or whitespace.
  **A path is ASCII and the only percent-encoding allowed is `%20`**: every other encoded byte (`%25`, `%2e`,
  `%2f`, `%5c`, `%00`, `%EF%BC%8F` and any other UTF-8, encoded letters and digits, lowercase hex) and every
  byte of 0x80 or more is a non-match, so nothing can double-decode, or be read as another character by a
  Unicode-normalizing upstream. The broker never decodes anything before comparing. Every pattern the matcher
  uses is a full match (a trailing newline never passes), no control character or whitespace is accepted in
  the URL or any matched string, and just before sending, the request object actually handed to the sender is
  compared with the frozen matched one (URL, target, method, body, headers). A prefix of only `/` needs `plans.allow_root_prefix`.
- **Query string.** A rule that writes (anything but GET, HEAD, OPTIONS) defaults to `"query": "none"`: any
  query string is a non-match. It may instead list the allowed key names (`"query": ["dry_run", "page"]`,
  values unconstrained, up to 16); the card shows them. A GraphQL rule must be `"none"`. Read rules default to
  `"any"`. In every mode keys must be plain (`A-Za-z0-9_.-`, never percent-encoded, no `;`), and method or body
  override parameters (`_method`, `method`, `operationName`, `variables`, `extensions`,
  `x-http-method-override`, `body`) are always refused, so a matching body cannot be changed from the URL.
- **Headers.** Exact names only, from the same allowlist the sessions use (`Accept`, `Accept-Language`,
  `Content-Type`, `User-Agent`, `If-None-Match`, `If-Modified-Since`, `Authorization`, `X-Csrf-Token`,
  `X-Updated-Csrf-Token`, `X-Requested-With`, `X-Api-Key`; plus `Content-Length`, checked to equal the body):
  `plans.allowed_request_headers` (default `Accept`, `Content-Type`, `Content-Length`, `If-None-Match`,
  `User-Agent`) chooses among them, and only `Authorization`, `X-Api-Key`, `X-Csrf-Token`,
  `X-Updated-Csrf-Token` and `X-Requested-With` may carry a placeholder (whatever the configuration lists); the
  first four must carry one, never a literal. A placeholder value must be exactly `(Bearer |Basic |Token )?{{NAME}}` with `NAME` a variable of
  the rule's own credential. `Content-Type`, when present, is one of the five session types
  (`application/json`, `application/x-www-form-urlencoded`, `text/plain`, `application/graphql`,
  `multipart/form-data` with a boundary) with at most `charset=utf-8`; a json or GraphQL rule needs
  `application/json`. All of this is checked on the TEMPLATE (a filled credential is a neutral token), so a refusal
  never depends on a secret's value. Anything else (`Host`,
  `X-HTTP-Method-Override`, `X-Forwarded-*`, `Transfer-Encoding`...) is a non-match, as is any duplicate
  header (case-insensitive). `Content-Length`, when present, must equal the body's size in bytes; chunked
  bodies are refused.
- **Override scan.** The sessions' fail-closed rule applies: the text `method` (case-insensitive) in any decoded
  form (percent, HTML entity, `\\u`/`\\x`/quoted-printable escapes, NFKC, up to five rounds, non-letters
  removed) anywhere in the URL after the host, in a header name or value, or in the body refuses the call
  (`why: override`). The only exceptions are text the rule itself declares and the approver sees on the card: a
  path prefix, listed query keys, listed top-level json keys and GraphQL variable keys that contain `method`, and the
  exact GraphQL document. Values and nested keys are always scanned. The code is the sessions' own
  (`sessions.override_problem`, `header_problem`'s Content-Type and placeholder rules), imported, not copied.
- **Body.** `none` (empty), `json` (top-level keys a subset of `keys`; every `pin` present with exactly the
  pinned string, boolean, integer or null; unpinned values are free and the card says so; nested values are
  never pinned), `graphql` (see below) or `any` (opt-in with `plans.allow_any_body`; shown in red). A rule with
  no `body` accepts only an empty one; a write must declare a matcher. All JSON is parsed strictly:
  duplicate keys at any depth, NaN/Infinity, integers beyond 2^53, lone surrogates, a BOM, trailing data,
  nesting over 8 and more than 64 members per object are non-matches. `Content-Type` must be exactly
  `application/json` (optionally `; charset=utf-8`). Strings compare byte-exact after decoding. A body over
  `plans.max_body_bytes` never matches.
- **GraphQL.** `query` must be **byte-equal** to the declared `document` (at most 4096 characters), with
  only `query`, `operationName` and `variables` in the object: a batch (an array), `extensions` (including
  persisted-query hashes) or any other key is a non-match. `variables` keys must be a subset of
  `variables_keys`; values are free. `operation_name` is required when the document has more than one
  operation. A document containing `mutation` or `subscription` anywhere (strings and comments too, on
  purpose) or that cannot be parsed is a **write**; it is accepted only with
  `plans.allow_graphql_mutation` (default false) and is then high.
- **Uses, rate, in-flight.** Every rule needs `max_uses`. A use is **reserved under the plan lock when the
  match succeeds, before the upstream call**; a failed or timed-out call still counts (no refunds). At most
  `plans.rate_per_min` released calls per plan in a sliding 60 s (`rate_limited`, with `retry_after_s`; it
  does not consume a use) and at most `plans.max_inflight` calls executing per plan (`inflight_limit`; the
  slot is released in a `finally`, and the 15 s sweep reconciles it against live threads). Check order: plan
  state and client, rule match, rate, in-flight, uses.

Nothing user-supplied is ever compiled as a regular expression. Not in v1: regex, JSON-pointer pins, wildcards,
schema matching, windows, sessions, renewal.

### Time, binding and revocation

- **Absolute deadline.** `expires_at = approved_at + granted_s`, fixed at approval, never moved by use, no
  renewal and no extend button. On the card you may pick a **shorter** duration than requested, never longer.
  A plan is dead if **either** the wall clock or the monotonic clock says so (a clock set back cannot revive
  it; suspend is covered by the wall check); expiry is enforced on every use and by the 15 s sweeper.
- **Per client.** A plan belongs to the authenticated client id; every operation re-checks it under the plan
  lock. The plan id (128 random bits, hex) is an identifier, never a bearer: it authorizes nothing without the
  client credential. Unknown, expired, foreign and malformed ids all get the **same 404**. Revoking a client revokes its
  plans. (`plans.allow_legacy`, which let the removed shared key submit plans, is ignored with a startup warning.)
- **Memory only.** A restart drops every plan (fail closed): calls get exit 7 `kind: unknown` and the job must
  submit again, which needs you.
- **Before and after sending.** Immediately before the request is sent (after the vault read and header
  substitution, which can take seconds) the plan's liveness is checked again: client active, plan active and
  inside its deadline on both clocks; if not, nothing is sent, the use is
  given back and the call fails with the fixed text "release failed: plan or client ended". The upstream timeout is
  `min(30 s, time left to the plan deadline)`. After the upstream answers the same check runs and a response for an
  ended plan or revoked client is discarded (answer 404 `plan not usable`, exit 7; the use of a call stopped before
  sending is given back, `plan_used` is audited only for a call cleared to go out, and no `http_failed` is logged for
  a call that never left). A plan becomes `exhausted` (terminal) only when every rule is used up and nothing is in
  flight, so a plan on its last use stays listed, revocable and counted against `max_active_per_client` until its call
  finishes; an exhausted plan answers 403 `uses_exhausted` (exit 8), like an exhausted rule. A deadline noticed by any operation (even a submit) is audited as `plan_closed`.
- **Revoke.** Clients tab, **Active plans** table (above Active sessions), Revoke (SSO, CSRF, same-origin). It takes effect before the
  next call; a call already released finishes. Terminal plans stay visible to their owner and History for an
  hour.
- **Per credential.** `"plans": false` in the credential's broker metadata refuses it in plans, checked at
  submit and at use. Per client: `clients.<id>.plans` with `enabled` and `max_minutes`.

### The card

Requests tab and the link page, behind SSO, CSRF and same-origin. It shows, generated by code from the
validated structure: each rule (method, URL, uses, body fixed / partly pinned / "not constrained", that a path
prefix covers a **subtree**), the worst case (calls, credentials, sites, per minute, whether anything changes
data, deletes or accepts any content), each credential's `allowed_hosts` surface, and the deterministic tier:
read-only rules low; rules that write medium; **high** for DELETE, an any-content body, a GraphQL mutation or
a **shallow prefix** (one path segment or fewer). A high plan needs a **second confirmation** (Approve, then
"This plan can ... Approve anyway?"); the server enforces it, so a forged plain approve is refused. A long
duration is not a reason. The card cannot be approved from a notification, a push or Home Assistant button, a
token or the link page's old form: only the SSO approval pages, with CSRF.

Hard caps (a manifest over one is a 400 naming the field): `max_rules` 20, `max_uses_per_rule`,
`max_total_uses`, `max_minutes`, `rate_per_min`, `max_body_bytes`, no any-body, no `/` prefix, no GraphQL
mutation, `deny_secrets`. Approver-fatigue limits (all 429): a card waits `pending_ttl_s` (900); `max_pending`
4 pending plans overall (`max_pending`) and `max_pending_per_client` 1 per client, validated so that
`max_pending` is at least `2 * max_pending_per_client + 1` (two clients can never hold every pending slot; the
effective ceiling is the smaller of `max_pending` and clients times the per-client cap); `max_active_per_client` 2 active;
`submits_per_hour` 6 per client; and a **denial cooldown keyed on the client id only** (never the
agent-chosen task text, so rewording a task bypasses nothing) that escalates 60 s, 5 min, 30 min with each
further denial and is forgotten after a quiet day. Plan cards have their own pending caps and never consume
the shared limit on pending requests. The refused-submission audit record is coalesced like `plan_miss`.
The card's "claimed source" is shown only if it is a plain user@host claim (letters, digits and `@._:+()[]-`);
otherwise the socket address is shown.

A plan-released call is never a pending request: while it runs it is not listed, counted, decidable or
expirable (nothing asks a human), and it appears (for the agent's poll) only once it has settled.

**A plan makes a client effectively exempt from its own `auto_approve_max` for exactly the approved calls; that
is the point**, and it is why you approve each plan. A plan never widens a credential's `allowed_hosts`,
`deny_secrets`, `plans: false`, a client's `auto_approve_max: "none"` or a client-level `plans.enabled: false`:
each is checked at submit and again at every use (a per-client deny wins over a plan). A catalog change in the
vault is seen within `CATALOG_TTL` (60 s); changes made through the broker apply at once.

### Notifications

Push, Home Assistant, Telegram and ticker carry **no Approve**, only Deny and More options: the text is
`Plan requested: <client name>, <n> rule(s): <secret names>` plus a link to the card. Every token channel
refuses to approve mode `plan`.

### Audit and History

| Event | Fields |
|---|---|
| `plan_issued` | `id` (the card), `plan_id`, rule count, `names`, `granted_s`, `expires_at`, approver, channel, peer, `manifest_hash`, `rules_hash`, task and description length and hash prefix |
| `plan_closed` | `plan_id`, `cause` (`agent`, `deadline`, `exhausted`), `uses` |
| `plan_revoked` | `plan_id`, `by`, `left_s`, `cause` (`human`, `client_revoked`), peer, client IP |
| `plan_used` | `id` (the call), `plan_id`, `rule` (index), `uses_left_rule`, `uses_left_plan`, `left_s` |
| `plan_miss` | `plan_id` (only the owner's), `reason`, `why` (the item that failed), `suppressed`; **coalesced** to 5 a minute per plan |

`plan_internal_error` (class name only) is hidden from agents. A plan-released call also writes the normal
`requested`, `approved` (`via: policy`, `decision_source: plan`, `plan_id`), `http_executed`, `delivered`, so
History shows "Decided by: plan abcd1234 (auto-approved), 3 h 12 min left". The agent audit view is a
deny-by-default whitelist: it sees `plan_id`, the rule index, uses left and a coarse reason, never the
approver, channel, cause, hashes or any text, and a plan-released call is a plain `approved`. Nothing in any
channel holds a secret, header value, body, document, `task`, `description` or exception text.

### Config

    "plans": {"enabled": true, "default_minutes": 30, "max_minutes": 480, "pending_ttl_s": 900,
              "max_rules": 20, "max_uses_per_rule": 500, "max_total_uses": 2000, "rate_per_min": 30,
              "max_inflight": 4, "max_body_bytes": 16384, "max_pending": 4, "max_pending_per_client": 1, "max_active_per_client": 2,
              "submits_per_hour": 6, "allow_any_body": false, "allow_root_prefix": false, "allow_graphql_mutation": false,
              "allowed_request_headers": ["Accept", "Content-Type", "Content-Length", "If-None-Match", "User-Agent"],
              "deny_secrets": []}

Validated at startup naming the field (unknown keys refused; `max_minutes` 1-720, the ceiling; routing and
framing headers cannot be allowed). `enabled: false` makes `POST /v1/plans` a 403 and every plan call a 404
`kind: unknown` (it is never turned into a prompt). `GET /v1/status` reports `features.plans`.
Per client: `"clients": {"c-1a2b3c4d": {"plans": {"enabled": true, "max_minutes": 60}}}`.

### Errors and exit codes

Unknown, expired, closed and wrong-client plans are always `404 {"error": "plan not usable", "kind": ...}`;
only the owner's retained record gets a specific `kind` (`ended`, `closed`, `revoked`), else
`unknown`.

| Situation | HTTP | `asb` exit |
|---|---|---|
| Manifest invalid or over a cap | 400 | 3 |
| Disabled, legacy client, never-auto client, `plans: false` or `deny_secrets` | 403 | 3 |
| Too many pending or active plans, or the same task denied recently | 429 | 3 |
| Call outside the plan (`no_rule` with `why`, `uses_exhausted` for a rule or the whole plan, `wrong_policy`) | 403 `{"error": "outside plan", "reason": ...}` | 8 |
| `rate_limited`, `inflight_limit` | 429 with `retry_after_s` | 9 |
| Plan not usable (`ended`, `closed`, `revoked`, `unknown`; also a call stopped mid-flight) | 404 | 7 |
| Denied / expired while pending | | 4 / 5 |
| Upstream status 400 or more | | 22 |

### Threat model for plans

An injected agent can submit a broad manifest: the caps refuse the widest shapes, every plan needs you to read
a code-rendered worst case, a high plan needs a second confirmation, and it can never reach beyond
`allowed_hosts`. The residual is approving without reading: treat an unexpected plan card as a possible
injection and deny it. A stolen plan id is useless without the client credential. A compromised client holds
the credential and can use its own live plans within their rules, caps, rate and deadline, nothing more; revoke
the client and its plans die at once. Not protected: what a matched call does at the target (the match
constrains the request, not the API's behavior), which is why every write is labelled "can change data".
## HTTP sessions (multi-step flows with one approval)

`asb http` is one call per approval. A flow that needs several related calls (log in and reuse a
session cookie, carry a CSRF token from one response into the next call) used to push agents into env
mode, where a program holds the raw secret. An **HTTP session** keeps the secret and the session state in
the broker instead. The design and its rationale are in
[proposals/http-sessions.md](proposals/http-sessions.md).

    asb session open NAME --for "purpose" --host H [--host H2]... [--methods GET,HEAD,POST] [--ttl 15m] [--max-calls N]
    asb http NAME METHOD URL ... [--session ID] [--capture NAME=header:X|cookie:NAME|json:$.a.b]...
    asb session status ID | asb session close ID

**What the human is approving.** A session is a time-boxed standing permission for one client, one
http credential, specific hosts and specific methods. The card says it plainly: this client may make
these calls with this credential to these hosts, without asking again, until the time runs out or the
call cap is used; each call is logged but is not shown to you as it happens. It lists the credential, hosts,
methods (anything beyond GET and HEAD is called out), the time limit (counted from the moment you
approve), the call cap and the client's name; the agent's purpose text is shown as its unverified claim
with every non-ASCII character escaped. You may shorten the time and the cap on the card; you cannot
lengthen them.

**Opening needs a human, unless a session rule covers it.** The open request is high by code (no model sees it), never
auto-approved by `approval: allow`, a single-call Always or SSH rules. A timed grant the human chose on a session card
covers later sessions: **Up to this rating** (`risk`; a session is rated high, so any session and any other use of the
credential) or **Everything** (`any`), for the chosen minutes or Always, and this client only. The older session-card
Always, which stored a session rule bounded by the card, is no longer offered (see
[Always on a session card](#always-on-a-session-card)). A human decides it on the approval site, with a notification button (push, Home Assistant,
Telegram; the usual `notify_actions` policy applies, and the request is always high) or in the approver app.
A button or app Approve opens the session with the limits the agent asked for; only the approval site, or an app's
full view at API level 5 (`choices.session_limits`), can shorten them. The one exception is an explicit `http_session` rule that bounds the whole manifest
([Auto-approving sessions](#auto-approving-sessions-http_session-and-ws_session)). It follows the other approval requests' rules for pending caps (3 requests, 2 session requests per
client), the deny cooldown per credential and the request TTL (`ttl_seconds`).

**Time-bound, abandoned at the deadline.** The deadline is `approval time + ttl` and is never moved:
no sliding extension, no renewal, no idle refresh. Default 15 minutes, hard maximum `sessions.max_ttl_s`
(default 60 minutes, ceiling 24 hours), minimum 30 seconds. At the deadline the cookie jar and captured values
are dropped, the session is marked expired, every further call with its id fails (HTTP 410, `session_expired`,
`asb` exit 7) and `session_expired` is audited. A sweeper does this every few seconds even when nobody
calls, and a lookup ends an overdue session itself. A session nobody uses still expires. A broker restart drops
all sessions (they are memory only). You can revoke one at any time on the Clients tab (immediate, audited) and
the agent can `asb session close ID`.

**Client-bound.** A session is bound to the authenticated client that opened it (see
[Clients](#clients-per-client-credentials-and-enrollment)). A call from any other client gets exactly the answer
an unknown id gets (404, `session_unknown`): no oracle on whether an id exists. Ids are 192 random bits, looked up by
their SHA-256 and compared in constant time. Revoking a client
ends its sessions at once.

**Scope (guardrails).**

- Hosts are required, each `HOST` or `HOST:PORT`, and the host must sit inside the credential's `allowed_hosts`: a session can only narrow, never widen
  (re-checked on every call, so narrowing the credential later also narrows the session). Http credentials only:
  ssh keys and credentials without `allowed_hosts` (env-only) are refused with a clear error. The manifest records and the card shows
  the port: a bare `HOST` means ports 80 (http) and 443 (https) only, `HOST:PORT` means exactly that port for either scheme. A call to
  any other port of an allowed host is refused.
- Methods default to GET and HEAD; others must be declared on open. A call outside the hosts, methods or call cap
  (`--max-calls`, default and cap `sessions.max_calls` 200) is **refused** with a specific error (exit 8), never
  prompted: the agent must open a new session, which you read in full. Refusals do not count as calls.
- A session call names exactly the session's credential and may not set a `Host` header. It is released
  without a prompt and without a model verdict. `asb http` without `--session` behaves exactly as before.
- **Redirects are never followed.** A 3xx is returned to the agent with its `Location` (masked); `Set-Cookie` on it is stored in the jar
  and stripped as usual. The agent makes a new call, which is scope-checked and counted like any other. This also means no redirect can
  change the method, port or host, and no hop goes uncounted. TLS verification, pinning and `tls_verify` are as for plain http calls.
- **Headers are allowlisted by exact name** (case-insensitive): `Accept`, `Accept-Language`, `Content-Type`, `User-Agent`, `If-None-Match`,
  `If-Modified-Since`, `Authorization`, `X-CSRF-Token`, `X-Updated-CSRF-Token`, `X-Requested-With`, `X-API-Key`. (The catalog has no
  "declared auth header" metadata, so no credential adds names.) Everything else is refused with one fixed message: `Content-Length` (urllib
  sets it from the bytes it sends, so the body on the wire is exactly the substituted body and never a second pipelined request),
  `Accept-Encoding`, `Connection`, `Expect`, `TE`, `Upgrade`, `Trailer`, `Transfer-Encoding`, `Content-Encoding`, `Host`, `Cookie` (the jar's), `Proxy-*`,
  `Forwarded`, `X-Forwarded-*`, `X-Original-*`, `X-Rewrite-*`, other `X-` names, duplicates, and so on. `Content-Type` must be one of
  `application/json`, `application/x-www-form-urlencoded`, `text/plain`, `application/graphql` or `multipart/form-data` with a `boundary`,
  with no parameter except `charset=utf-8`. A header value that contains a placeholder is allowed only if the whole value is
  `{{NAME}}`, optionally preceded by `Bearer `, `Basic ` or `Token `.
- **The checks never depend on a secret.** The header and method-override checks run on what the agent wrote, with credential placeholders replaced
  by a neutral token; captured values (chosen by the upstream, scanned when captured and again after substitution) are substituted. A credential
  whose value contains `method` neither changes the outcome nor produces a different error; a credential value with a line break or other illegal
  header character gets the same generic `invalid request` error as any other bad header.
- **Method override is refused by one fail-closed rule.** A session call is refused (fixed message, not charged) if the agent's URL path, parameters,
  query or fragment, any header name or value, or its body contains the text `method` (case-insensitive) in any decoded form: raw, up to 5
  rounds of percent-, HTML numeric entity (`&#109;`, `&#x6d;`), `\uXXXX`, `\xNN` and quoted-printable (`=6D`) decoding with NFKC
  normalisation, and each of those with every non-letter removed. Bodies are scanned as UTF-8, latin-1, UTF-16/32 (when NUL bytes or a BOM suggest it) and double-encoded text, so fullwidth or mojibake spellings cannot hide; a body that is not valid UTF-8 is refused unless it is multipart/form-data or sent as `body_b64` (then all views are still scanned). Userinfo in the URL is refused. A multipart body that declares a
  Content-Transfer-Encoding is refused. This covers `_method` fields in a query, path, form, JSON or multipart, encoded and mixed-case
  variants and `;` separators, without any parser that could disagree with the upstream's. It deliberately also refuses legitimate fields such
  as `payment_method`: a call that needs one must use plain `asb http` without `--session` (one approval per call). The check runs once per call on the agent's text, and again on the substituted text only when the call uses `{{session.NAME}}`. A GET or HEAD call cannot carry a body. A captured value containing `method` (same
  forms) is not stored, so an upstream cannot poison a later call.
- **Refusals are metered and the audit log cannot be flooded.** A refused call is not charged against the call cap, but every refusal (scope, method,
  header, override, missing capture, call cap used, and a refund for a call that never left the broker) counts against a per-session budget of 10;
  the 11th ends the session (`session_ended`, `reason: refusal_budget`, exit 7). `session_refused` audit lines are coalesced: the first 5 per minute
  per session (or per client for unknown ids), then a counter that rides on the next logged line as `suppressed`.
- **Memory.** A session call's body and headers are not kept after the request details are retained; finished results are pruned 30 s after they
  settle, at most 4 uncollected results are kept per session (older ones turn into a "discarded" failure), and a client that never polls cannot pin memory.
- **Masking set.** A response is masked with the values held before it (a deleted or rotated cookie or token may be echoed), those it sets or offers
  (even if the jar, the cap or the method-text rule rejects them) and those held after. One rule for https-only values: every capture taken from an https response (header, cookie or JSON, whatever its source) is only ever
  substituted into a call whose final url is https; this is enforced where the capture values are read, under the same lock, so a concurrent rotation cannot
  flip the outcome (a refusal before anything is sent, not charged). `set-cookie` headers cannot be captured (use `cookie:NAME`), and a Secure cookie is never
  sent over http.
- **No free oracle on a secret.** Characters and length of the url and headers are checked on what the agent wrote, before the call is charged. After the
  credential is substituted the call is charged whatever happens, with one generic `invalid request` error for any content-dependent failure. At most 100
  placeholders per call in total (a metered refusal). Overdue sessions are swept before the per-client and total caps apply, and an upstream error after
  the deadline or a revoke is `session_expired` (exit 7); the body read is bounded by the deadline.
- **Bounded work.** URL and header values up to 8192 characters, 50 headers, 100 placeholders of up to 64 characters, body up to 256 KB (a larger body is refused with a fixed message; use plain `asb http` for big uploads: every session body is scanned, so its size is bounded).
  Placeholders are scanned in linear time, and the store lock is held only for dictionary work (never for a scope check or an upstream
  call), so one hostile or slow call cannot delay another client's lookup, revoke, close or sweep.
- **In-flight calls do not outlive the session.** A call runs with a timeout of at most 30 seconds and never past the deadline. When the
  upstream answers, the session is checked again: a revoke, close, client revoke or the deadline in the meantime discards the response
  (the agent gets the fixed `session_expired` error, the cookies it set are not kept). A session call has status `running`, never
  `pending`: it is not an approvable request, no card or button exists for it, and `decide` refuses it.
- **Clock.** Deadlines use the monotonic clock; wall time is only for display and the audit log. A wall-clock step backward neither
  extends nor shortens a session.

**State held per session (memory only).**

- A **cookie jar**: cookies from upstream responses are stored per exact host and sent only to that host. `Domain` is
  ignored (it never widens), `Path` is honoured, `Secure` cookies are neither accepted from nor sent over plain http,
  `Max-Age` and `Expires` are honoured. At most 50 cookies of 4096 bytes. `Set-Cookie` headers are removed from every
  response the agent sees.
- **Captured values**: `--capture NAME=header:X-CSRF-Token | cookie:NAME | json:$.a.b[0]` stores a value from the final
  response (the minimal JSONPath allows dotted keys and array indexes only; anything else is a usage error and nothing
  is sent). A value must be short text without control characters. At most 16 per session and 8 expressions per call;
  repeating a name replaces it, which is how a rotating CSRF token is followed. They are used as `{{session.NAME}}` in the
  URL, headers and body (substituted in one pass), never returned. A capture that finds nothing is reported by name
  (`NOT captured`), and a `{{session.NAME}}` that was never captured refuses the call. A value must be printable ASCII (anything else is not stored and is reported as not captured).
- A session call can stream its body too (`asb http ... --session ID -o FILE`): the same ticket and relay as a plain
  download (see [Responses](#downloads-asb-http--o-file)); it costs one call, charged when the ticket is issued and given
  back if the ticket is never used. Header and cookie captures work; a `json:` capture does not.
- Credential, cookie and captured values are masked in the response body and headers if the upstream echoes them
  (exact-match masking like http mode, but for values of 8 or more bytes; shorter values are not masked because that would corrupt ordinary words and numbers in a response, and the card says so). A response header the agent did not
  capture (for example a CSRF header) is an ordinary header and is visible.

**Errors and exit codes.** Messages are fixed text; no exception text reaches an agent, a log, the audit log, history or a
page (only class names and coarse categories such as `timeout`, `connection`, `tls`, `dns`, `invalid request`).

| Situation | HTTP | `code` | `asb` exit |
|---|---|---|---|
| unknown id, malformed id, another client's id | 404 | `session_unknown` | 7 |
| expired, closed or revoked (told to the owner only) | 410 | `session_expired` | 7 |
| out of scope (host, port, method, credential), method override, body on GET/HEAD, call cap used, missing `{{session.NAME}}`, bad placeholder | 403 | `session_refused` | 8 |
| bad capture expression or open parameters | 400 | none | 2 (client-side) or 3 |

**Config** (validated at startup, naming the field):
`"sessions": {"enabled": true, "default_ttl_s": 900, "max_ttl_s": 3600, "max_calls": 200, "max_per_client": 3}`.
`GET /v1/status` shows `features.http_sessions` with these values. There is also a fixed cap of 20 open sessions in total.

**Audit events.** `session_requested`, `session_opened` (client, hosts, methods, ttl, max calls, expiry; `shortened`
when you lowered the limits), `session_used` (call number and cap, host; the call itself is also an ordinary request:
`requested`, `approved` with `via: session`, `secret_read`, `http_executed`, `delivered`), `session_refused` (reason
class: `max_calls`, `method`, `body`, `host`, `credential`, `placeholder`, `missing_value`, `header`, `unknown`, `expired`,
`closed`, `revoked`, `presend`), `session_closed`, `session_expired`, `session_revoked` (who), `session_ended` (`reason: refusal_budget`). Only the first 8 characters of
the id are ever logged (and a host string at most 255 characters); no cookie, captured value or credential is in any record. The agent's own audit view
([above](#what-a-client-sees-of-the-audit-log)) shows its client's session events through a deny-by-default whitelist
(no approver, no policy). The Clients tab has an **Active sessions** list: credential, client, hosts, methods, live
time left, calls used and the cap, and Revoke (CSRF-protected, audited).

**Threat model.** A session is a time-boxed standing permission: size it by what the card says. A stolen id is
useless without the owning client's key; with the key it can do only what the card allowed until the deadline. A
prompt-injected agent can spend the session inside its scope but cannot widen it, extend it, or turn out-of-scope
calls into prompts. A malicious upstream cannot redirect the credential or cookies anywhere: redirects are not followed. What
masking cannot stop: an upstream that echoes a value in a transformed form (encoded or split), and a program on the
agent's machine that has its own access to the broker's client key.

## WebSocket sessions (the broker holds the connection)

HTTP mode cannot speak WebSocket (`Upgrade` and `Connection` are forbidden headers), and env mode would put the token in
a script's environment. A **WebSocket session** lets the broker open the `ws://` or `wss://` connection itself, sign
in with the credential, and relay text frames for the agent. The token never reaches the agent. The motivating case is
Home Assistant's `/api/websocket` (registry, dashboard and device edits).

It lives in the same session table as HTTP sessions (so lookup, the per-client binding, tombstones, expiry, revoke, client
revoke and the Clients tab are one implementation) and is a separate kind. Code: `secret_broker/wssessions.py` (sessions,
config, handshake steps), `secret_broker/wsproto.py` (a minimal RFC 6455 client over `socket`/`ssl`, stdlib only).

**Approval.** `asb ws NAME URL [--ttl N] [--max-frames N]` asks for a session. The card is **always HIGH**, decided
by code with no model call, never auto-approved by policy `allow`, a single-call Always, timed grants, SSH rules or
`auto_approve_max` (only an explicit `ws_session` rule bounding the whole manifest can, see
[Auto-approving sessions](#auto-approving-sessions-http_session-and-ws_session); the card's Always chip stores one, see
[Always on a session card](#always-on-a-session-card)). A human decides it on the approval
site, with a notification button or in the approver app; a button or app Approve opens it with the requested limits, and
only the approval site, or an app's full view at API level 5, can shorten them. The card names the credential,
`scheme://host:port`, how the credential signs in, the time limit (fixed from approval, never extended) and the caps; the
approver may shorten the time and frame cap, never lengthen them. The agent supplies no purpose text (it is refused); the
path and query it chose are shown escaped and labelled unverified, and are not in the notification. The session is the
unit of approval: **what the agent sends once approved is filtered only by the credential's own lists**, `ws.allow_send`
(these message types go without asking; any other waits for the human, see [Held messages](#held-messages-a-type-not-on-the-allow-list))
and `ws.deny_send` (never these), both set by the operator and listed on the card.

**Setup (never agent input without the human).** The Credentials tab's WebSocket card sets it (see
[Editing credentials](#editing-credentials-the-credentials-tab)); an agent can only propose one for the human to
apply ([Proposing a WebSocket setup](#proposing-a-websocket-setup)). A credential can open a WebSocket session only if its broker metadata has a `ws`
object (fail closed: with none, the open is refused). The credential also needs `allowed_hosts` as for http; the host and
port of the URL must be allowed by the same rule as http (`ws` defaults to port 80, `wss` to 443; a bare name entry allows
any port, `host:port` exactly that port). TLS follows the credential's `tls_fingerprint` / `tls_verify` as for http, otherwise
the certificate and name are verified, with SNI set to the original host name.

    "ws": {
      "handshake": "home-assistant",                    // a preset, or {"steps": [...]}, or {"wait": X, "send": Y, "expect": Z}
      "query":   {"access_token": "{{VAR}}"},            // optional: added to the upgrade URL query, URL-encoded
      "headers": {"Authorization": "Bearer {{VAR}}"},    // optional: Authorization, Sec-WebSocket-Protocol, Origin only
      "origin": "https://app.example.com",               // optional: no Origin is sent unless configured
      "subprotocols": ["graphql-ws"],                    // optional: offered, at most one may be chosen by the server
      "allow_send": ["get_states", "ping"],              // optional: types sent without asking; others wait for the human
      "deny_send": ["auth/sign_path"]                    // optional: types never sent (a preset has its own default)
    }

* **Steps** are an ordered list (at most 8) evaluated in the broker. `{"send": Y}` sends one text frame: Y is a JSON
  value whose strings are filled (`{{VAR}}`; the broker encodes the JSON, so a value cannot break out of its string) or a
  text. `{"expect": X, "timeout": 10, "max_bytes": 65536, "skip": 0}` waits for a text frame matching X: a JSON object
  (every field present with an equal value in the parsed frame, same types) or a text (an exact substring). There are no
  regular expressions. `skip` is how many non-matching frames may be passed over; any other mismatch, a binary or oversize
  reply, or a timeout fails the open. **Server first** (Home Assistant: wait for `auth_required`) is a first `expect` step;
  **client first** is a first `send` step; multi-step flows (identify, subscribe, wait for ready) are more steps. Replies
  consumed by the steps are never shown to the agent.
* Examples. Client first: `{"handshake": {"steps": [{"send": {"op": "login", "key": "{{VAR}}"}}, {"expect": {"ok": true}}]}}`.
  Multi-step: `{"steps": [{"expect": {"op": "hello"}}, {"send": {"op": "identify", "token": "{{VAR}}"}}, {"expect": {"op": "ready"}, "skip": 1, "timeout": 15}, {"send": "{\"op\":\"subscribe\"}"}, {"expect": "subscribed"}]}`.
  Token in the URL: `{"query": {"access_token": "{{VAR}}"}}`. Token in a header: `{"headers": {"Authorization": "Bearer {{VAR}}"}}`.
* A **text** `send` step (not an object) is sent with the placeholder replaced verbatim and is NOT JSON-escaped: a value with
  a quote or a backslash would break the message. Prefer an object template, which the broker encodes.
* The preset `home-assistant` is `expect {"type":"auth_required"}`, `send {"type":"auth","access_token":"{{VAR}}"}`,
  `expect {"type":"auth_ok"}`.
* `{{VAR}}` is the credential's only variable (a credential with several names the one it means). A placeholder is allowed
  only in a `send` step, the `query` values and the `headers` values. The broker owns `Host`, `Upgrade`, `Connection` and
  every `Sec-WebSocket-Key/Version/Extensions/Accept` header: they are never settable, and `headers` takes only the three
  names above (so `httpcheck.FORBIDDEN_HEADERS` and everything else stay out). The agent cannot set a query parameter that
  the credential's `query` owns (compared percent-decoded, `+` as space, case-folded; a `;` in the agent's query is refused), and
  the credential's parameters are placed before the agent's.
* A bad `ws` setting makes the credential invalid in the catalog (reported like any other bad metadata).

**Relay.** `asb ws send ID TEXT`, `asb ws recv ID [--wait S] [--max N]`, `asb ws close ID`, and `asb ws ID` as a
line-oriented stdin/stdout relay (each stdin line is one text frame; each received text frame is one output line, with
newlines replaced by spaces; it lingers `--linger` seconds, default 2, after the last line or frame, and leaves the session
open unless `--close`). The id is printed by `asb ws NAME URL`; `export ASB_WS_SESSION=ID` lets later commands omit it (a
separate variable from `ASB_SESSION`, so `asb http` is never turned into a call on a WebSocket session). A credential
named literally `send`, `recv` or `close` cannot be opened with the shell form. API: `POST /v1/requests` with
`{"mode":"session","kind":"ws","names":[NAME],"url":URL,"ttl_s":N,"max_frames":N}`, then `POST /v1/ws/send`
`{"session","text"}` and `POST /v1/ws/recv` `{"session","wait","max"}` (long-poll, at most 25 s) returning
`{"frames":[{"seq","type":"text","data"}|{"seq","type":"binary","bytes":N,"b64"|"withheld"}],"queued","truncated","closed","close_reason",
"expires_in","frames_left"}`; close uses `{"mode":"session_close"}`. Text frames only go out; a binary frame arrives as `{"type":"binary","bytes":N,"b64":...}`, or
`"withheld":"credential"` instead of `b64` (audited `ws_frame_withheld`) when it holds the credential in any form, starts
or ends inside one (8+ bytes; a secret may straddle two frames). Fragmented messages are reassembled; pings are answered by the broker; a close frame ends the session
once the queued frames are read.

**Limits** (config `"ws_sessions"`, validated at startup with hard ceilings; defaults in parentheses): `enabled` (true),
`default_ttl_s` (900), `max_ttl_s` (3600, at most 1 h), `max_frames` (1000, each direction), `max_bytes` (8 MiB, each
direction), `max_frame_bytes` (1 MiB, also the largest reassembled message), `idle_s` (300), `max_per_client` (2),
`recv_queue_frames` (256), `recv_queue_bytes` (4 MiB). One connection per session; at most 20 open sessions in total. Inbound
caps count every wire frame (pings and fragments too) with a small allowance for the sign-in. Control frames (pings) count toward the inbound cap on purpose (it bounds a ping flood), and a server ping is not activity for the
idle timeout (so a server cannot keep a session alive forever by pinging; the TTL bounds it anyway); an agent's `recv`, including a
long-poll, and its sends are activity. A frame that has started must
finish within 30 s (slow-drip peers are closed). An agent is rate limited per session (burst 60, 20 per second) and may have at most 2 `recv` calls in flight (429 beyond). The
**receive queue never drops**: when it is full the broker stops reading the socket (TCP flow control pushes back on the
server) and reports `truncated: true` on the next `recv`; collect frames more often. Exceeding a cap, an oversize frame or a
protocol violation closes the connection (close codes 1008, 1009, 1002, 1007) and ends the session once the queue is
read; outbound caps refuse the send (exit 8) and keep the session.

**Protocol checks.** The handshake request is fixed (no extensions or compression offered, no cookie, no agent header). The
answer must be `101` with a correct `Sec-WebSocket-Accept` (constant-time compare), `Upgrade: websocket` and
`Connection: Upgrade`; a redirect, any other status, a missing or wrong accept, an extension, an unoffered subprotocol,
a duplicated security header or an obs-fold fails the open. Client frames are masked with a fresh key. Server frames must be
unmasked, have no reserved bit, a defined opcode and the shortest length encoding; control frames are at most 125 bytes
and unfragmented; text must be valid UTF-8; sizes are checked from the frame header before any payload is read.

**Destination guard.** The connection is made with `DestGuard.connect`, the same code HTTP calls and HTTP sessions use:
the name is resolved once, every address must pass (no loopback, link-local, metadata, this host's own addresses, the broker's
own ports, `destination_deny_cidrs`), and the socket goes to the validated address. No redirect, no environment proxy. The
agent learns only `connection` for a refusal.

**Masking and what is never exposed.** (Binary frames, the rolling cross-frame check and head-window masking are described under
[Responses](#websocket-frames).) Every text frame returned is masked by the shared masker (`masking.py`: the credential's
values in their usual encodings), and additionally: a JSON frame is parsed and every decoded string and key masked (so mixed
`\uXXXX` escapes are seen through; the frame is re-serialised only when something was masked), matching is also done
case-insensitively, and a partly percent-encoded spelling is masked. **Across messages** the broker holds back the end of a
message that could still turn into the start of a secret (a proper prefix, one character or more, of any spelling) and joins it to
the next message, so a secret split over any number of messages is masked; the held text is flushed as a mask when the
connection ends. The cost: a plain-text message ending in a character that starts some spelling of a secret waits for the next one and is delivered
together with it (a complete JSON document is never held, so JSON protocols such as Home Assistant's are unaffected). Residual: a hostile server that splits the
secret across separate frames inside structured JSON values cannot be fully masked, nor one that splits it across frames while also mixing spellings
(for example a partly percent-encoded or partly `\\u`-escaped secret cut mid-escape): the cross-message guarantee is for a secret split in ONE spelling (the
raw value or any of the forms the masker knows), same class as a server that transforms it. The hold can also replace a held tail with `***` when the
connection ends, even if it was not a secret. A server that transforms the secret in some other way (rot13, its own encoding) still defeats it, as for http. The URL, headers and sign-in messages exist only in memory and on the wire: they are in no
response, log, audit record or card; the failure text to the agent is a fixed class (`could not connect (connection | tls |
dns | timeout | handshake refused | frame too large)`), never exception or server text.

**Catalog freshness and binding.** While any session exists the sweeper re-reads the vault catalog at most once a minute (shared by HTTP and WebSocket
sessions), so a credential disabled, narrowed or stripped of its `ws` setting in the vault ends an idle session within about a minute. A WebSocket session is bound
to a fingerprint of its credential's variables, TLS policy and `ws` setting taken when the card was made: a change before the open refuses it, a change after ends
the session (as revoked). The client and the scope are checked again under the session lock right before the session is created (the handshake runs unlocked),
and status reads go through the same check. Open sessions are counted per kind against their own caps (`sessions.max_per_client` for http,
`ws_sessions.max_per_client` for WebSocket, pending requests included), with the global limit of 20 across both.

**Ending.** The deadline is fixed (never extended). A session also ends on `asb ws close`, on revoke (Clients tab) or client
revocation (the socket is closed at once, best effort close frame), after `idle_s` without a data frame in either direction,
when the server closes or the connection fails, and at a broker restart. The agent gets exit 7 afterwards. Another client, a
made-up id, an HTTP session id and a revoked client all get the same `404 session_unknown` answer.

**Audit.** `ws_session_requested`, `ws_session_opened` (client, `host:port`, ttl, caps, `tls`, whether a handshake ran, a fixed-vocabulary
`signin` summary), `ws_session_refused` (coalesced like `session_refused`; reason class such as `frames_cap`, `bytes_cap`,
`frame_size`, `rate`, `denied_type`, `not_json`, `untyped`, `held_waiting`, `held_too_late`, `held_too_large`, `held_unshowable`, `held_denied`, `open_connection`, `open_handshake_refused`), `ws_session_closed` (`reason`: closed, expired, revoked, idle, peer_closed,
ws_error; `frames_in/out`, `bytes_in/out`, `messages_in`, `close_reason`, `host`), `ws_allow_changed` (`op`, the `types`, `allowed_n`, `user`, `channel`, `request`) and, for a held message, `requested` with mode `ws_message` (`message_type`, `message_bytes`, `message_sha256` prefix). **Counts and byte totals only, never frame
contents.** Only the first 8 characters of the id are logged. The agent's audit view shows its own ws events through the
same deny-by-default whitelist.

**Threat model.** An approved session lets the client send anything to that server as the credential until the deadline: size
it by the card. **That includes commands that create new credentials on the server** (Home Assistant's
`auth/long_lived_access_token` and `auth/sign_path`, for example): what the server returns is a new secret the masker has
never seen, and it outlives the session and its revocation. The card says so. The operator can block message types per
credential with `ws.deny_send` (a list of exact JSON `type` values; matching outgoing frames are refused with a fixed error,
non-JSON frames are refused too, so a credential with `deny_send` set accepts JSON frames only); the `home-assistant` preset blocks the known credential and user-management commands by default (`auth/long_lived_access_token`, `auth/sign_path`,
`auth/delete_refresh_token`, `config/auth/create|update|delete`, `config/auth_provider/homeassistant/create|admin_change_password|delete`, `supervisor/api`)
and `"deny_send": []` clears that. The list is a guardrail, not a complete list. This is a
blocklist for known dangerous commands, not a filter: everything else is relayed. For a credential that should only read,
set **`ws.allow_send`** instead (or as well): a list of up to 50 exact `type` values (it may be empty: then every
message asks). A frame must be one strict-JSON object (no top-level array) whose `type` is plain text; anything else is
refused before it reaches the server ("this credential accepts one JSON object with a plain `type` per frame", audited
`ws_session_refused` with reason `not_json` or `untyped`). A listed type is sent; a denied type is refused as below,
whether or not it is listed; any other type is **held** for the human (see
[Held messages](#held-messages-a-type-not-on-the-allow-list)). A read-only Home
Assistant session, for example, is `"allow_send": ["get_states", "get_config", "get_services",
"config/area_registry/list", "config/device_registry/list", "config/entity_registry/list", "render_template", "ping"]`.
The card, the Credentials tab, the Policies tab and a proposed setup list the allowed types. The list's entries are read
on every send, so adding or removing a type applies to open sessions at once; adding or removing the whole list ends
open sessions (whether a list exists is part of the session's binding). It fails closed: with a deny list set, a frame must parse as strict JSON
(no duplicate keys, no NaN/Infinity, nesting at most 16, no lone surrogate, no BOM), the `type` of the object (or of each object in a top-level array)
must be text and not denied, and no denied name may appear anywhere in the frame (raw or decoded, any case), so a parser difference with the server cannot
smuggle one through. A prompt-injected agent can spend the
session but cannot extend it, reach another host, read the configured token from a frame, or turn a refusal into a prompt. A hostile server can send frames up to the caps, pause the reader only by flow control,
and hold a slow frame for 30 s; it cannot make the broker dial elsewhere (no redirects, one pinned connection).

### Held messages: a type not on the allow list

On a credential with `ws.allow_send`, a frame whose `type` is on neither list is not refused: the broker holds it and
asks the human, as a request of mode `ws_message` (risk medium, never auto-approved by any policy or rule). `/v1/ws/send`
answers `202 {"status": "pending", "id", "type", "expires_in"}`; `asb ws send` and the line pipe print
`asb: message type X is not on this credential's allow list; waiting for the human to approve it...` on stderr and wait
(exit 4 denied, 5 expired). The session stays open while it waits (a held message does not count as idle), but only one
message may be held per session: another unlisted type meanwhile is refused (`409`, reason `held_waiting`; the slot is
taken under the session's lock, so two sends at once make one card). The wait is capped by the session's remaining
time; with under 15 s left the message is refused (`held_too_late`). Also refused instead of held: a frame over 8 KB
(`held_too_large`: the human must be able to read all of it), a frame the card cannot show as it would be sent because
it carries the credential, raw or escaped (`held_unshowable`), and, after the human denied a type, any later message of
that type on the same session (`held_denied`, for the rest of the session; the denial and each such refusal count
against the session's refusal budget).

The card shows the message type, server and session, the frame's size and full SHA-256, the current allow list and the
**whole message**: the object the server will parse (strict JSON, so no duplicate keys), pretty-printed, every
non-ASCII and control character as a `\uXXXX` escape, nothing cut or scrubbed, in a scrolling box (with a warning
when part of it looks like a password, token or key). It is shown in full only on the approval page and an approver app's full view, never in a notification,
the audit log or the request's stored spec; the frame lives in memory on the request until it is settled. Its token
notifications (web push, Home Assistant, Telegram) carry only Deny and More options; an app's quick prompt may send
it on the four facts, and an older approver app offers only Deny (and a link to the page). The human can:

- **Send once**: the held frame is sent as is; the broker checks its SHA-256 against the one the card showed before
  sending, and the next such frame asks again.
- **Always allow this type**: adds the type to the credential's stored `ws.allow_send` (vault metadata, the same
  list the Policies tab edits) and sends the frame, so the type passes without asking from then on, in this
  session and every later one. Audited `ws_allow_changed` with `channel` and `request`. Offered only when the list
  has room and the broker can write credential metadata.
- **Deny**: nothing is sent; the agent's command exits 4. Denying a held message does not put the credential in the
  deny cooldown (the session is already approved), but that type is refused on that session from then on.

An approved message is sent only if the session is still open and still within the credential's current setup when
the human decides; otherwise it fails ("message not sent: ..."). The audit log records the session, host,
`message_type`, `message_bytes` and the first 16 hex characters of `message_sha256`, never the frame.

When a session ends (closed, expired, revoked, idle or ended by the server) while a message waits, its card is settled
at once as failed ("message not sent: the session ended") and the frame is dropped; whatever way a held message ends,
the broker forgets its frame. The agent's poll of a sent message answers `approved` with the same counts every time
(a lost response is not a failure), and `asb` also reads an older broker's `released` as sent.

A `ws_session` rule with `allow_send` still pins the list as before: once a type is added (by Always or on the
Policies tab) the credential's list is no longer inside the rule's, so the rule stops matching and the next session
asks a human, who sees the widened list once. A session such a rule opened is bound to the rule's list for its whole
life: it sends without asking only the types on both the rule's list and the credential's current one, so a type
added later is held in that session (its card says so) and a type removed later is held too.

**Editing the list on the Policies tab.** A credential with a `ws` setup gets a **WebSocket message types** section on its
Policies page: the current list with a **Remove** button per type, a box to add types (one per line, confirm tick
required), **Remove the list** (confirm tick; every message then goes without asking and open sessions end) and,
for a credential without one, **Start an allow list** (empty: every message asks). It posts to `/policies/ws_allow`
(CSRF-protected) and saves through the same path as the Credentials tab (`credential_changed`, plus
`ws_allow_changed` with `op` `add`, `remove`, `start` or `clear`). Removing a type or starting a list narrows and needs
no widening tick; adding types or removing the list is widening.

## Vault session lifetime

The vault is not kept open (the local backend drops its decrypted contents after
`idle_timeout` in the same way). With the `bw` backend it is unlocked on demand,
kept for `idle_timeout` seconds (default 300) after its last use, then logged
out (`backend_closed` in the audit log). With `prewarm` (default true) it is
unlocked when a request is *created*, so the slow login/unlock overlaps with the
human reaching to approve; a run of approvals within the window is fast.
Nothing is released before approval either way.

**Changes made in a Bitwarden client.** The broker pulls the vault (`bw sync`) at
most every `sync_interval` seconds (default 60; `0` = before every read), so an
edit, a rotated value or a new item appears within about a minute. Naming a
credential the catalog does not have also pulls the latest first (at most every
10 seconds), so asking for something you just added needs no wait. A pull that fails
is logged (`vault_sync_failed`) and the broker keeps serving what it has.

Mount a persistent directory for the CLI's state (`BITWARDENCLI_APPDATA_DIR`,
see `deploy/compose.yaml`). The CLI keeps its device identifier there across
logouts; without it, every login from a fresh container is a *new device* and
your vault server emails you ("new device logged in") each time.

Approving or denying takes effect immediately: the decision is audited
(`decided`) and the approver's page answers at once. Releasing the secret
happens in the background; if that fails, the failure goes to the audit log and
the requesting client, never to the approver.

## Backend contract

The broker core talks to its credential store only through the `VaultBackend`
contract in `secret_broker/backends/base.py`. Bitwarden, the encrypted local
store and the test backends are implementations of it; nothing outside a
backend's own module knows about organizations, collections, item type numbers,
a CLI or a server. A new store (another password manager, a cloud secret
manager, a database) is one module plus one registry entry.

### Package layout

| Module | Contents |
|---|---|
| `backends/base.py` | `VaultBackend`, the error classes, `Item`, `CatalogRow`, `AutoShape`, `BackendSpec`, capability names, shared helpers |
| `backends/registry.py` | `register()`, `build_backend(cfg)`, entry-point loading |
| `backends/bitwarden.py` | `BwBackend`, `BwServeBackend` (everything Bitwarden-specific, including `organization`, `collection`, `serve`, `prewarm`) |
| `backends/local.py`, `backends/localstore.py` | `LocalBackend` and the encrypted store it keeps |
| `backends/file.py` | `FileBackend`: plaintext JSON, tests only |
| `backends/memory.py` | `MemoryBackend`: the minimal reference implementation |

`from secret_broker.backends import ...` exports the contract names and the bundled backends.

### Vocabulary

- **item**: a named record: a `login`, a `note` or an `ssh_key`. Names are
  case-sensitive but looked up leniently (see `get`).
- **field**: one value of an item: `password`, `username`, `notes`, `private_key`,
  or a custom field name. `None`, `""` and `"auto"` mean the item's natural secret:
  password for a login, notes for a note, private_key for an ssh_key.
- **meta**: the item's broker metadata, a JSON object (nested objects allowed),
  kept under the reserved field name `broker`.
- Reserved names: `broker`, `previous_value`, `previous_replaced_at`. They can be
  read (except `broker`) but never written through `put`, and never count as an
  adoptable field.

### Required methods

| Method | Contract |
|---|---|
| `get(item, field) -> str` | The value (`""` if present but empty). Lookup: the exact name, else the one case-insensitive match; two case-insensitive matches raise `BackendInvalid`. `previous_value` / `previous_replaced_at` are readable after a `keep_previous` write. A note's `notes` value has surrounding whitespace removed. `BackendNotFound` for a missing item or field, `BackendInvalid` for `broker`. Opens the store on demand. |
| `put(item, field, value, create=False, keep_previous=False, meta=None)` | `create=True` makes a new item in one atomic write: field `password` makes a login, `notes`/auto a note, `private_key` an ssh_key (needs `meta["ssh_public_key"]`), any other name a note with that custom field; `BackendConflict` if the item exists (also case-insensitively). `create=False` replaces the value of an existing field (`BackendNotFound` if the item or field is missing); `keep_previous` first copies a non-empty old value to `previous_value` and the time to `previous_replaced_at`. `meta`, when given, replaces the metadata. `value` must be a `str`; reserved field names raise `BackendInvalid`. |
| `catalog() -> list[CatalogRow]` | One row per item with metadata: `{"item", "meta"}` (`meta` is None only if the stored text is not an object). With the `adopts` capability also one row per login, note or ssh_key without metadata and with something usable: `{"item", "meta": None, "auto": AutoShape}`. Shapes only, never values. Cards, identities and items outside the backend's own scope are never listed. Sees current state. |
| `set_meta(item, meta)` | Replace the metadata with `meta` (nested objects preserved exactly). `BackendNotFound`, or `BackendInvalid` if `meta` is not an object. A backend that cannot persist metadata raises `NotSupported` and omits the `set_meta` capability; the broker then refuses policy edits ("Always allow", guidance, SSH rules) instead of failing late. |
| `delete(item)` | Remove the item. A missing item is not an error. |

`AutoShape` (what an item without metadata could offer; the broker derives
the secret's name, variables and host policy from it):

    login/note:  {"login": bool, "username": bool, "password": bool, "notes": bool,
                  "fields": ["custom field names that hold a value"], "uris": ["https://..."]}
    ssh_key:     {"ssh_public_key": "ssh-ed25519 AAAA..."}      (the public half only)

An empty login, a note with no text, or an ssh key missing either half has no shape and is not adopted.

### Optional capabilities

`backend.capabilities` is a `frozenset` of these names. Each optional method has
a default in the base class that raises `NotSupported`, and the core only ever
asks `"name" in backend.capabilities` (it never probes attributes).

| Capability | Method(s) | Used for |
|---|---|---|
| `set_meta` | `set_meta` works | Always-allow, standing approvals, SSH rules and hosts, guidance edits. |
| `create_login` | `create_login(item, username, password, uri=None, notes=None, meta=None)` | `restructure` (real username/password/URL fields). |
| `edit_item` | `edit_item(item, new_name=None, meta=None, drop_meta=False)` | `restructure`; rename or replace/remove metadata. |
| `delete_field` | `delete_field(item, field, meta=None)` | Really remove one field's value (the editor's Remove). A custom field is removed, a built-in `password`/`username`/`notes` is cleared, `None`/`""`/`"auto"` mean the item's natural field, `previous_value`/`previous_replaced_at` (either) remove both; a missing field is not an error, `broker` and `private_key` and a missing item are refused (`BackendInvalid`, `BackendNotFound`). `meta`, when given, is written in the same write. Implemented by `memory`, `file`, `local` and `bw`. |
| `warm` | `warm()` | Unlock ahead of the first read, in the background, while a human reaches to approve. A backend whose `prewarm` setting is off omits it. |
| `on_event` | `backend.on_event = fn` | Audit hook `fn(name, **fields)`; fields are names, counts and reasons only. A raising callback is ignored. |
| `adopts` | `catalog()` returns adopted rows | Items without metadata become credentials with safe defaults. |
| `export_items` | `export_items() -> list[Item]` | Migration: every login/note/ssh_key in scope WITH values (treat as secret). |
| `import_items` | `import_items(items, overwrite=False) -> names` | Migration: write whole `Item`s atomically. |

`close()` is part of every backend (the default does nothing): release helper
processes and unlocked state; always safe to call, repeatedly, from any thread;
the backend reopens on next use.

### Rules every backend follows

- **Thread safety.** Any method may be called from many threads at once. A write
  is atomic, and a successful write is visible to the next read from any thread
  and to a re-opened backend on the same storage.
- **No secret in an exception.** Messages, `repr` and chained causes name items and
  fields, never values, passwords, keys or tokens: the broker logs them.
- **Typed errors.** Every failure is a `BackendError` subclass; never a bare
  `KeyError` or `OSError`.
- **No values in events or logs**, ever.

### Error classes

| Class | Meaning | Broker behavior |
|---|---|---|
| `BackendRateLimited` | The store throttled us (HTTP 429). | Guidance applies retry it with backoff. |
| `BackendUnavailable` | Cannot be reached or opened now: server down, timeout, wrong or missing key, damaged file. | Broker stays up, keeps its last catalog, retries on the next refresh; guidance applies retry it. |
| `BackendConflict` | Item already exists, or the store changed under us. | Create refused; guidance applies retry it. |
| `BackendNotFound` | No such item or field. | Reported as invalid. |
| `BackendInvalid` | Malformed or forbidden request: reserved field, non-string value, non-object metadata, ambiguous name. | Reported as invalid. |
| `NotSupported` | The optional capability is not implemented. | Reported as invalid; the core checks capabilities first. |

`backends.error_class(exc)` maps an exception to the coarse class the broker
shows and audits (`rate_limited`, `backend_unavailable`, `conflict`, `invalid`,
`other`). It decides by the exception class first; a plain `BackendError`, or a
foreign exception, falls back to its text (`too many requests`, `timed out`,
`409`, `not found`, ...). Only the class is kept or shown, never the text.

### Configuration and the registry

`backend.type` selects a registered `BackendSpec(name, build, validate, doc)`.
`validate(cfg)` raises `BackendConfigError` naming the field (`backend.path: ...`)
and never opens files or connects; `build(cfg)` makes the backend. An unknown
`type` stops the broker at startup, naming `backend.type` and listing the known
types. Bundled types: `bw`, `local`, `file`, `memory`.

    from secret_broker.backends import BackendSpec, register
    register(BackendSpec("mystore", build=lambda b: MyStore(b["url"]),
                         validate=check_my_config, doc="My store. Keys: url."))

A third-party package can ship a backend without touching the broker: expose a
`BackendSpec` (or a zero-argument function returning one) in the
`secret_broker.backends` entry-point group. A plugin that fails to load is
logged and skipped, never fatal.

### Writing a backend

Subclass `VaultBackend`, set `kind` (the short type name `GET /v1/status`
shows) and `capabilities`, implement the five required methods, and run the
conformance suite. `secret_broker/backends/memory.py` is the minimal correct
implementation (about 150 lines) and the model to copy. `Item` is the neutral
record for adoption, import and export: `name`, `kind` (`login`, `note`,
`ssh_key`), `username`, `password`, `notes`, `uris`, `fields`, `meta`,
`private_key`/`public_key`; `auto_shape(item)` computes the `AutoShape`.

### The conformance suite (acceptance test)

`tests/backend_contract.py` defines `BackendContract`, a reusable mixin of about 100
tests that exercises the whole contract: create/read/update semantics and
error classes, `previous_value` and its timestamp, metadata round trips including
nested objects, catalog rows (explicit, adopted logins, notes, custom fields and
ssh keys, empty items, cards and identities ignored, disabled metadata), delete,
the case-insensitive then unique lookup rule, reserved and aliased field names,
unicode, multiline and 64 KiB values, "no secret value in any exception",
concurrent creates, updates and reads, persistence across a re-opened backend,
visibility of another instance's writes, idle lock and reopen, `close()`
idempotence, and every optional capability (create_login, edit_item, delete_field, warm,
on_event, export/import, and `NotSupported` for what is not declared). Tests for
a capability a backend does not declare are skipped, and tests for an
undeclared optional method check that it raises `NotSupported`.

    class MyBackendContract(BackendContract, unittest.TestCase):
        persistent = True            # reopen() gives a fresh object over the same storage
        def make(self, **kw):        # a NEW, EMPTY backend (idle_timeout=... if supports_idle)
            return MyBackend(tempfile.mkdtemp())
        def reopen(self, backend):
            return MyBackend(backend.path)

A backend is conformant when its subclass passes. `tests/test_backends.py` runs
it for `MemoryBackend`, `FileBackend`, `LocalBackend` (file and env key sources),
and `BwBackend` / `BwServeBackend` against the fake `bw` of `tests/test_e2e.py`.

## Clients: per-client credentials and enrollment

Every machine or user is a **client** with its own credential, and this is the only way in: a leaked key
can be revoked for one machine, requests are attributed to a verified client, and rules can be scoped to
one. (The old single shared key, `client_key_file`, was removed; see
[The removed shared key](#the-removed-shared-key).)

### The credential

The client generates 32 random bytes (`asbc1_` + base64url) locally and keeps them in `client.json`
(0600). The broker stores only `sha256("asb-client-secret-v1\0" + secret)` and compares in constant
time (`hmac.compare_digest` against every stored hash, no early exit). A request presents the secret in
`X-Client-Key`. Python's standard library has no
Ed25519 signing and `asb` must stay stdlib-only, so this is a bearer secret, not a keypair.

**Deviation from the issue (written reason):** the enrollment request carries the *hash*, not the
secret. The broker never sees the secret until the client uses it, so there is nothing secret in the
enrollment body for a proxy to log. The hash cannot be used as a credential.

### Enrollment endpoint

`POST /v1/enroll` and `GET /v1/enroll/<id>` on the client API are the only unauthenticated paths (apart from `GET /v1/approver/config`, public settings served only when `approver_api` is set, and `POST /v1/approver/receipt`, which only marks an APNs push delivered and needs the nonce that push carried).
Body `{"name", "hash", "claim"}`: exactly those keys, at most 1024 bytes. It creates one thing: a
pending enrollment (never a request: no notification button, link, token or Home Assistant hook can
decide it). The reply is `{id, code, expires_in, interval}`; `id` is a 128-bit random token only the
enroller holds, and the poll returns nothing but that enrollment's status (and, once approved, its
client id and name).

- Limits (fixed-window, per source address and global): 3/10 submissions per minute, 6/20 per hour;
  polls 90/600 per minute; at most `enrollment.max_pending` (3) pending, 2 per source; a source whose
  enrollment was denied or expired waits 5 minutes; the client list holds at most 100 rows. All
  limiter maps are bounded. The listener sees the socket peer, so behind a reverse proxy every
  client looks like one source and the limits act as global ones (`X-Forwarded-For` is never trusted
  on this path).
- No oracle: a name that belongs to an enrolled client is accepted like any other (the human sees
  the clash on the card and must rename). Only duplicate *pending* names, the same hash, a code
  clash and caps are answered specifically. Error strings are fixed; no exception text.
- Notification: one per accepted enrollment, naming the proposed name only, with no buttons and no
  token. Expiry: `enrollment.ttl_s` (600, 30-3600).
- The card (Requests tab) shows the name (editable), the claim marked unverified, the source address
  and the confirmation code `XXXX-XXXX` = base32 of `sha256("asb-enroll-code-v1\0" + hash)`, the
  same code `asb enroll` prints. Approve and Deny exist only on the SSO-authenticated listener behind
  the CSRF token and same-origin checks. A human must refuse any enrollment they did not start. A
  newly enrolled client has no client-scoped rules.

### The client store

`clients.json` next to the audit log (0600, atomic write with fsync of the file and its directory):
id (`c-` + 8 hex, random, never reused), name, hash, created, approved_by, last_seen, last_source,
request count, state (`active`/`disabled`/`revoked`), the unverified claim, the enrolling address, the last
reported `asb` version, and when and by whom it was disabled. Hashes only; nothing secret. Statistics (counts, last
seen, version) are held in memory exactly and written at most every 5 minutes (a revoke, disable, rename or
enrollment writes at once). A `legacy` block (the removed shared key's counters, written by older builds) is
ignored on load and dropped on the next write.

The file is `"version": 2`. Older files (no version, or 1, without the version and disabled fields) load unchanged;
an unknown `state` still makes the whole list unreadable (fail closed). **Rolling the broker back to a build before
the `disabled` state, while a client is disabled, therefore makes the list unreadable** until the file is fixed:
enable (or revoke) disabled clients first.

- **Disable** is reversible and means *auto-deny*. The client's key still identifies it, so the door answers, but
  every endpoint of the client API returns `403 {"error": "this client is disabled"}`: one fixed label, nothing
  else (no name, id or state of anything). It is checked before any request is created, so no standing approval,
  Always, timed grant, SSH rule, auto-approve rule, plan, session or enrollment is ever evaluated for it, and
  nobody is notified. One `client_disabled_denied` audit event per client per 30 s (with a `suppressed` count)
  records it; the row's last seen and version keep updating (so you can see it still tries) but the request count
  does not. Disabling denies the client's waiting requests (reason "this client is disabled", no name cooldown) and
  ends its open sessions; its rules and plans are **kept** (they cannot be used, and plans still end at their
  deadline) and everything that has not expired applies again after **Enable**. A disabled client keeps its name
  (a new enrollment cannot take it) and is not offered as a scope for new rules. Like revoke it takes effect in
  memory first; if the write fails it is retried (an enable that is not yet saved is lost by a restart, which leaves
  the client disabled, the safe side). Revoke still works on a disabled client and wins.
- **Version tracking.** `asb` names its version in its `User-Agent` (`asb/1.4 (+https://...)`). On every authenticated request the broker keeps the version it reports, parsed strictly
  (`asb/` then digits and dots, at most four fields) and never stored in any other form, so no client-chosen text
  reaches a page or the audit log. A request without a well-formed one (another tool, a missing header) leaves
  the last known version alone. The Clients tab shows it, and an **upgrade recommended** icon when it is older than
  the threshold: `clients.min_version` in the config when set (`"1.2"`; `"none"` turns the recommendation off),
  else the newest version this broker build knows. Comparison is numeric field by field. A client whose version is
  unknown shows "version unknown" and is never flagged. The icon is informational; nothing is refused for it.
  The sudo helper (`asb-root-exec`) has its own client and names itself `asb-root-exec/<version>`: the record keeps
  which program reported the version (`client_kind`), the tab shows "sudo helper 0.1.0", and a helper is never
  compared with the newest `asb` (a helper client enrolled by `asb enroll` shows that `asb` version only until the
  helper's first request replaces it).
- **Update notice.** The same threshold drives a notice in `asb` itself. The broker adds one field,
  `latest_client_version`, to the answers a client already reads (`GET /v1/status`, `GET /v1/secrets`, and the
  `202` answer to `POST /v1/requests`), built in one place (`clientver.expected`, `Broker.with_client_version`). It
  is the threshold above (`clients.min_version`, else `LATEST_CLIENT_VERSION`), the same for every client, and only
  a digits-and-dots version of the grammar the Clients tab parses; it is left out when `clients.min_version` is
  `"none"`, when `clients.update_notice` is `false`, or when the configured value is not a version. The broker sends
  no URL, text or instruction: a client that is older than the version prints its own compiled-in release link
  (`https://github.com/rgregg/agent-secret-broker/releases/latest`) and its own instructions, so a compromised or
  impersonating broker can neither point an agent at a hostile download nor hand it commands. The client treats the
  broker's value as untrusted: anything that fails the grammar is ignored without a notice or an error. The notice
  is two lines on **stderr** only (stdout and exit codes never change), at most once a day per machine (state in
  `$XDG_STATE_HOME/asb/update-notice`, else `~/.local/state/asb/`, written atomically; if it cannot be written the
  notice is skipped rather than repeated), and never from `asb status`, `asb version` or `asb guide`, which show the
  state deliberately. `ASB_NO_UPDATE_CHECK=1` turns it off on a machine. It makes no request of its own. The second
  line tells the *agent* to ask the human first and not to update on its own; `asb version`, `asb guide` and the
  `asb agent-setup` block carry the steps (download only from the release page, verify the `.sha256`, keep a backup,
  replace the binary at `command -v asb`, confirm with `asb version`, never pipe a download into a shell). No part
  of `asb` downloads or installs anything. A fork changes the release URL in
  `crates/asb-cli` (`RELEASE_URL`); it is deliberately not configurable at run time.

  The same machinery tells the human when the instruction blocks `asb agent-setup` wrote are older than the block this
  `asb` writes (`AGENT_BLOCK_VERSION`). That check is entirely local: no field from the broker, no request, no
  instruction file is ever written. It reads, at most 256 KiB each and without following a link further than
  `agent-setup` itself would, the user-scope and current-directory project instruction files, and reports only a
  well-formed block of a lower version (a damaged one, an absent one and a newer one are silence, so someone who never
  ran `agent-setup` or removed the block is not nagged). The line names at most three files (paths with control
  characters escaped, nothing else from a file) and tells the human to run `asb agent-setup` and agents not to edit
  their own instruction files. Same rules as the update notice: stderr, once a day (`agent-notice` beside
  `update-notice`; unwritable means skipped), `ASB_NO_UPDATE_CHECK=1`, never from `status`, `version` or
  `agent-setup`. `asb version` always shows the state (`agent instructions: ...`).

- **Revoke** takes effect on the next request and sets state in memory under the lock before
  anything else; `Broker.create` re-checks the client under the request lock, so no request of a
  revoked client can be created or stay pending, and approving one that was pending is refused. The
  client's waiting requests are denied (without a name cooldown), its timed grants, Always
  approvals and SSH rules are removed, and `client_revoked` records the counts. A revoked row stays
  (so the error says "revoked") until removed on the Clients tab.
- **Durable or fail closed:** if the write fails, the revocation stays in effect in memory (it wins
  over loaded state), the Clients tab shows a warning, `asb status` reports `client_list: unsaved`,
  one `clients_file_write_failed` (error class only) is audited, and the save is retried on the next
  request, every 10 s and at SIGTERM. A restart before it succeeds would lose it: fix the disk. If
  the file exists but cannot be read or parsed at startup, **no per-client credential is accepted**
  (`clients_unavailable`, `client_list: unreadable`), enrollment is off and the file is never
  overwritten: with the shared key gone, that means no agent request is accepted until the file is
  fixed or removed. A missing file is a fresh install.
- Rename keeps the id; audit records carry both.

### Config

    "enrollment": {"enabled": true, "ttl_s": 600, "max_pending": 3},
    "clients": {"min_version": "1.1",                   // optional: flag clients older than this; "none" = never
                "update_notice": true,                  // false: do not tell clients which version is current
                "c-1a2b3c4d": {"risk": {"auto_approve_max": "none", "auto_modes": ["http"]}}}

The override block is keyed by client id (shown on the Clients tab; ids are random, so set it after
enrolling and restart). `min_version` (digits and dots, or `none`) and `update_notice` (true or false) sit beside the ids.
Validated at startup, naming the field.

### Per-client rules

Every Always approval, timed grant and SSH host rule has a **client scope**: `*` (any client) or one
client id.

- A rule made from a card defaults to the requesting client; the card has an explicit "any client"
  choice (`rule_scope`; any unrecognised value means the requesting client). The SSH rule form on the
  credential's Policies page has a client select (default: any client, as such rules always were).
- Resolution: a request is covered by a rule scoped to its client or a rule for any client (its own is
  tried first, then the global one; a read-only rule that does not cover a POST falls through to a
  global any-method rule). A rule for client A never applies to client B. Creating a client rule that a
  global rule already covers is a no-op.
- Ceilings: `risk.auto_approve_max` and `risk.auto_modes` are the defaults; a client's override wins.
  A credential's own `auto_modes` still beats both. A client with `auto_approve_max: "none"` **always
  prompts**: unlike the global `none` (which still honours timed grants and SSH rules) it blocks
  `approval: allow`, store-create, Always, timed grants and SSH rules for that client.
  `approval: allow` itself is a property of the credential and stays global. Presence suppression
  concerns the approver, not the client, and is unchanged.
- Storage and migration: a global rule is written exactly as before (no `client` field), so existing
  vault metadata, `ssh_rules` and `grants.json` load as global and nothing changes on upgrade. Only a
  client-scoped Always/SSH rule carries `client` (an older broker rejects that credential's metadata
  until the rule is removed: **remove client-scoped rules before downgrading**). Client-scoped timed
  grants are stored under `client_grants` so an older broker drops them instead of widening them.
- The credential Policies pages show who each rule applies to; the Clients tab lists each client's own rules.
  Revoking a client removes them.

### The Clients tab

One compact row per client (or "No clients are enrolled yet."): a **status icon** (active, disabled, revoked), the
name, when it was last seen, the `asb` version with an upgrade icon when due, a
**rules count**, and icon controls: rules, rename (pencil), disable/enable, revoke (X), and for a revoked row a
trash icon that removes it from the list. Every icon is a labelled control (`aria-label` and tooltip, keyboard
focus, a visible focus ring); colours come from the theme variables. Everything else is in four pop-over dialogs
per client, opened from the row:

- **Details** (click the name): id, the unverified host it claimed, who approved it and from where, last seen and
  source, request count, version, effective ceiling, and the controls with a one-line explanation of disable
  versus revoke.
- **Rules**: every rule scoped to that client: timed approvals, Always approvals, SSH host rules, Policies-tab
  auto-approve rules, `auto_approve` config rules (read-only: "set in the configuration file") and active plans.
  Credential names link to the credential's Policies page. Each revocable rule has a revoke control that posts
  to the existing endpoint (`/grants/revoke`, `/policies/ssh_rules/revoke`, `/policies/auto_rules/revoke`,
  `/plans/revoke`) with its CSRF, same-origin and SSO checks, plus `back=clients` so you land on this tab. Rules for
  any client are on the credentials' Policies pages, not here.
- **Rename** and **Revoke** (which asks for confirmation).

The list is plain HTML. The icon controls are links to the dialogs; with script they open modally (focus moves in,
Escape or the backdrop closes, focus returns to the control) and without it the dialog's `:target` style shows it in
place with a Close link. Scripts run under the page's nonce CSP. Pending enrollments stay on the Requests tab (their
card has a pending icon); the Clients tab says how many are waiting. The Active plans and Active sessions tables
follow the list. `POST /clients/disable` and `/clients/enable` follow the rename/revoke pattern (SSO identity,
trusted peer, CSRF, same-origin, fixed result notes).

### Audit events

`enroll_requested` (name, claim, peer, code), `enroll_decided` (approved/denied/expired, approver),
`enroll_refused`, `enroll_notify_failed`, `client_revoked` (counts of denied requests and removed
rules), `client_disabled` (denied requests, ended sessions), `client_enabled`, `client_disabled_denied` (one per
client per 30 s window; `suppressed` count), `client_renamed`, `client_rename_refused`, `client_removed`, `client_auth_failed` (reason
`bad_key`/`revoked`/`clients_unavailable`; one record per source per 30 s with a
`suppressed` count; never key material), `clients_file_corrupt`, `clients_file_write_failed`,
`clients_file_recovered`, `client_admin_read_set`, `client_admin_read_expired`. Request events gain `client_id` and `client_name`; `grant_created` and
`ssh_rule_created` gain `rule_client`. None of the new events reaches the agent API. Neither the
secret nor its hash is ever logged (the code is the only derived value), and no exception text.

### Admin read: read-only admin views for an agent

An agent that maintains the broker sometimes needs facts the human sees on the Clients tab: which clients run an old
`asb`, what the broker was built from, which hosts and TLS pins a credential has, whether requests are failing
validation. **Admin read** lets one client read those, and nothing else. Design:
[proposals/agent-read-only-admin.md](proposals/agent-read-only-admin.md).

**Turning it on.** In a client's **Details** dialog (click its name on the Clients tab), under **Admin read**, pick
**8 hours** or **7 days** and press **Turn on** (`POST /clients/admin_read`, `hours=8|168`, with the usual SSO,
trusted-peer, CSRF and same-origin checks; `hours=0` is **Turn off**). The row then shows "admin read until ...".
The role is held **in memory only**: it is never written to `clients.json`, so it ends when its time runs out
(monotonic clock), when you turn it off, disable, revoke or remove the client, or when the broker restarts. Enabling a
disabled client does not bring it back. Only an active client can get it. The same dialog lists the client's last 50
admin reads and refusals.

**The routes** (client listener, the client's own key, `GET` only):

| Path | What it returns |
|---|---|
| `/v1/admin` | `{"enabled": bool, "views": [...]}`; works without the role, so an agent can tell whether it has it |
| `/v1/admin/clients` | `threshold`, and per client: `name`, `state`, `version`, `kind` (`asb`, `sudo_helper` for the sudo helper's client, or empty when the version is unknown), `outdated` (never true for a helper), `last_seen` (rounded down to the hour), `last_source` (the exact address), `claim_unverified` (the claimed `user@host`), `created` (day), `self` |
| `/v1/admin/broker` | `version`, `build_time`, `started_at`, `uptime_s`, `latest_client_version`, `backend_type`, `notify` (transport types), `features` (which features are configured, booleans), `client_list` |
| `/v1/admin/credentials[?name=N]` | per credential (internal secrets excluded): `name`, `kind` (`http`, `ssh`, `oauth2`, `websocket`), `vars` (`[]` for SSH), `allowed_hosts`, `tls_pins`, `ssh_fingerprint`. Never a value |
| `/v1/admin/failures[?days=1..30]` | completed UTC days only (default 7): `by_client` and `by_credential` counts of requests rejected by validation, by class (`unknown_credential`, `bad_url`, `host_not_allowed`, `bad_body`, `unknown_var`, `var_conflict`, `wrong_kind`), and `auth` (`client_auth_failed`, `client_disabled_denied` per day); `available` is false until the startup scan of the audit log finishes |

**The boundary.** A view holds only facts fixed before any approval decision, or that do not depend on one. So
no view says anything about approval policy, risk, grants, rules, YOLO, guidance, approver presence, notifications
or their delivery, approvals, denials, expiries, waiting requests, or upstream results, and none is changed by them.
View 4 counts only `http`, `env` and `session` requests whose rejection text is in a fixed validation table
(`admin_api.VALIDATION`, each entry pinned by a test to where the broker raises it); every other rejection (cooldowns,
caps, plan policy, exec, sudo, SSH signing) is not counted. A credential that is no longer in the catalog drops out
of `by_credential` when it is read. The counts live in memory, built from the audit events as they are logged plus a
scan of the last 64 MB of the audit log at startup; there is no separate file.

**Gates, in order:** the listener's peer checks, the client key, a limit of 30 admin calls per client per 10 minutes
(every authenticated admin call counts, with the role or without; 429 `admin_rate` with `Retry-After`), the method
(`POST`, `PUT`, `PATCH` and `DELETE` are 405 `admin_method` and the body is never read; `HEAD`, `OPTIONS` and other
verbs get the listener's usual 501 before any of this), the role (403 `admin_off`, so without it every admin path
looks the same), then the view and query (404 `admin_view` / `admin_not_found`, 400 `admin_query`). Every response is
`Cache-Control: no-store` (as are all client-API JSON answers now). A `failures` answer over 256 KB drops whole days,
oldest first, from all three series and says `truncated: true`; any other view that large is 500
`admin_too_large`. TLS pins are written `sha256:<hex>`, as `asb fingerprint` prints them.

**Audit.** `admin_read` (view, client, peer, rows, truncated, and `name` for one credential) and
`admin_read_refused` (reason; at most one record per client and reason per 30 s, with a `suppressed` count) are in
the caller's own `/v1/audit` (`view`, `rows` and `reason` only).
`client_admin_read_set` (hours, 0 for off; who and from where) and `client_admin_read_expired` are human-side events
the agent API never returns.

**The CLI** is `asb admin`: `asb admin`, `asb admin clients [--outdated]`, `asb admin broker`,
`asb admin credentials [NAME]`, `asb admin failures [--days N]`, each with `--json`. See [cli.md](cli.md#admin-read).

### What a client sees of the audit log

`GET /v1/audit` is scoped: every client receives only events stamped with its own `client_id` (so other
clients' requests, names and ids, and system events, are not returned, whatever the filters, `--request`,
`--after` or `--tail`), plus its own name on `requested`. No key gets the unscoped view.

### The removed shared key

Older builds also accepted one shared key for every machine (`client_key_file`, switched by
`legacy_client_key: allow|deny`), shown as the pseudo-client `legacy` / "shared key (legacy)". It is gone:
every request must present an enrolled client's own key. Upgrading needs nothing beyond having enrolled every
machine (`asb enroll`) first.

- **Old settings never stop the broker.** `client_key_file`, `legacy_client_key`, a `clients.legacy` override and
  `plans.allow_legacy` are ignored; startup prints one `warning: ... is no longer used ...: ignored` line for each
  one present, so a deploy does not depend on editing the compose file first. The key file is never read; remove the
  setting and the secret at your convenience.
- **The old value is just a wrong key.** Presenting it gets `401 bad client key`, audited as `client_auth_failed`
  with reason `bad_key` like any other.
- **Old history stays readable.** Audit entries, history and the request detail page keep the `legacy` client id
  they were written with; the detail page labels it "the shared key, since removed", and anything that labels a
  stored rule scope shows `legacy` as "shared key (removed)". A rule or grant still scoped to `legacy` loads but
  can never match; revoke it from the credential's Policies page. `legacy` stays reserved as a client name.
- `GET /v1/status` no longer reports `features.legacy_client_key`.

## Identities on pages and edge proxies

SSH identities (`user@host`, `account@server`) and the SSO user look like email addresses. An edge proxy in front of the
approval site, notably Cloudflare's **Email Address Obfuscation** (Scrape Shield), rewrites anything of that shape in
HTML text and the page then shows `[email protected]`. The broker does not depend on the proxy's behaviour: every
page and fragment passes through `emailsafe.shield`, and the known identity sites call `emailsafe.text`, which emit

    <!--email_off-->bob<span>@</span>laptop<!--/email_off-->

so no single text node matches an address (the `<span>` is inline: the text selects, copies and is read as `bob@laptop`)
and the proxy's documented opt-out comment is there as well. Only text nodes are touched, never attributes, scripts,
styles, textareas or titles. If you would rather turn the proxy feature off: Cloudflare dashboard, the zone, **Scrape
Shield**, **Email Address Obfuscation** off (or a Configuration Rule for the approval hostname). Not verified against
a live Cloudflare zone: the tests scan every page for an address-shaped text node.

## Audit

JSONL, hash-chained, mode 0600, on the broker host. Never contains secret
values, header values or bodies (those live in the separate, short-lived
[request-details store](#request-details-headers-and-body)).

Events: `startup` (policies in force), `requested`, `assessed`, `notified`,
`secret_read`, `approved`/`denied`/`expired`/`failed` (with `via` user or
policy, approver, reported client IP, latency), `http_executed`, `http_download_ticket`/`http_download_started`/`http_download_finished` (see [Responses](#downloads-asb-http--o-file)), `ws_frame_withheld` (a binary WebSocket frame held back; session and byte count), `delivered`,
`escalated`, `stored`, `request_detail_viewed`, `plan_issued`/`plan_used`/`plan_miss`/`plan_closed`/`plan_revoked` (see Plans), `grant_created`/`grant_used`/`grant_revoked`/`grant_expired` (see Standing approvals), `standing_change_failed`, `config_warning`, `policy_changed`, `policy_change_refused`, `policy_change_failed`, `guidance_changed`
(secret, user, peer, length, sha256 prefixes of the old and new text, never the
text), `guidance_change_refused`, `guidance_change_failed`, and
security events `auth_failed` (Home Assistant hook), `client_auth_failed`, `rejected`, `approval_viewed`,
`approval_forbidden`, `approval_stale`, `bad_request`, `discovery`,
`ha_decide_refused`, `ha_decide_dropped`, `ha_hook_any_device`, `telegram_decide_refused`,
`telegram_poll_error`.

    python -m secret_broker.audit verify audit.jsonl
    python -m secret_broker.audit show audit.jsonl approved names=example-api

`verify` detects edited or removed records mid-file. Tail truncation is not
detectable from the file alone: keep the log off the agent's host.

### Audit API for the agent

`GET /v1/audit` and `GET /v1/audit/verify` on the client API, authenticated like the other
`/v1` endpoints with `X-Client-Key` (no key, a wrong key or the Home Assistant hook key: 401).
They give the agent a **redacted** read-only view so it can debug its own requests
(`asb audit`). No approval is needed. The full record stays in the audit file and the SSO
History page.

Why redacted: what the agent can see must not reveal approval context (which secrets
auto-approve, risk verdicts and reasons, policy), or the agent could favor credentials that
skip the prompt. Redaction is a **whitelist**: for each event type only the fields below are
returned, and unknown fields are dropped. **Deny by default**: an event type that is not in
the whitelist is not returned at all (not even as an empty envelope, which would still show
that something happened and when), and does not count toward `count`. A test requires every
event the broker emits to be either whitelisted or listed as hidden, so a new event forces a
decision. Hidden on purpose:

- Notification holding (`notify_held`, `notify_released`, `notify_dropped`): shows when the
  approver had a page open.
- Guidance proposals: `guidance_proposed`, `guidance_proposal_result` and `guidance_changed`
- Guidance drafts: `guidance_suggested`, `guidance_suggest_refused` and `guidance_suggest_failed`
  (the `requested` event for mode `guidance` shows names and mode only, never text).
- Credential requests: `credential_provided` and `credential_refused` (the human's entry and refused forms).
- Policy and risk: `startup`, `assessed`, `escalated`, `policy_changed`,
  `policy_change_refused`, `policy_change_failed`, `policies_viewed`, `ha_hook_any_device`,
  `config_warning`.
- Policy by absence. These exist only when a human was asked or acted, so their absence on
  a request would mark it as auto-approved: `notified`, `decided`, `decision_refused`, and
  `dashboard_`/`push_`/`ha_`/`link_decide_refused`.
- Approver presence and activity, so the agent cannot time requests for when you are away:
  `approval_viewed`, `request_detail_viewed`, `approval_stale`, `approval_forbidden`,
  `csrf_refused`, `dashboard_viewed`, `history_viewed`, `push_subscribed`, `push_revoked`,
  `push_refused`, `push_test`, `ha_decide_dropped`, `approver_auth_refused`, `approver_rate_limited`,
  `approver_api_discovery_failed`, `approver_link`, `notify_failed`, `approver_app_connected`,
  `approver_app_silent`, `webpush_send_failed`, `webpush_subscription_removed`, `push_unconfirmed`,
  `push_confirmed`, `push_watch_stopped`, `push_receipt_flood`.
- Server-identity policy: `ssh_hosts_changed`, `ssh_hosts_change_refused`, `ssh_hosts_change_failed`,
  `ssh_sign_refused` (a key's `ssh_hosts.allowed_hosts` is approval
  policy; the refusal itself is already returned to the client without the allowed list).
- Policies-page auto-approve rules: `auto_rule_created`, `auto_rule_revoked`, `auto_rule_expired`,
  `auto_rule_refused`, `auto_rule_change_failed`, `auto_rules_state_corrupt`,
  `auto_rules_state_write_failed`, and `auto_rule_used` (a rule-approved request shows as a plain `approved`; for a
  session it also carries the effective `ttl_s` and `max_calls`).
- Standing SSH rules: `ssh_rule_created`, `ssh_rule_used`, `ssh_rule_revoked`,
  `ssh_rule_expired`, `ssh_rule_refused`, `ssh_rule_change_failed`,
  `ssh_rules_state_corrupt`, `ssh_rules_state_write_failed`, and the `rule_id` /
  `decision_source` fields (a rule-approved request shows as a plain `approved`).
- Browser telemetry: every `client_event` (page loads, visibility, service-worker delivery
  diagnostics) and `client_event_dropped`. Even the delivery diagnostics only occur when a
  human was notified or acted, and the rest shows whether a page is open. The full
  telemetry stays in the audit file and the SSO History page.

Free text that an error can supply is reduced to a fixed class; a notification failure
reports `other`, since "notify failed" would show that a human was to be asked.
A request that policy approved shows `approved` with `channel` and `approver` null, the
same shape as a human approval. Never returned: risk, model verdict, reasons, summary text,
`via`, `always_requested`, latency on decisions, the `adopted` and catalog name lists, secret
values, tokens, nonces, hashes, `prev`, approver IPs.

Parameters (all optional; unknown, repeated or malformed ones are a 400 with a short message):

| Parameter | Meaning |
|---|---|
| `request=ID` | one request's timeline (default order `asc`) |
| `event=A,B` | event types (lowercase names, up to 20) |
| `secret=NAME` | requests/reads that name this secret |
| `since=`, `until=` | ISO-8601 (`2026-10-18T01:02:03Z`) or relative `90s`, `15m`, `2h`, `3d` |
| `source=S` | the client label (`user@host`) that made the request |
| `limit=N` | 1-500, default 100 |
| `before=SEQ` / `after=SEQ` | cursors (not both): older than / newer than that seq |
| `order=asc\|desc` | default `desc`; `asc` with `request=` or `after=` |

Response: `{"events": [{"seq", "ts" (ISO UTC), "event", "request" (id or null), ...fields}],
"next": seq or null, "truncated": bool, "count": n}`. `next` is the value to pass as `before`
(order `desc`) or `after` (order `asc`) to continue; null means the scan reached the end.
`truncated` is true when the response hit its size cap, the scan bound, or the query reached
the edge of the indexed window.

Limits: 60 requests per minute per client key (bounded limiter map, oldest evicted); response
body capped at 256 KB; a query examines at most 50,000 lines; the index covers the newest 64 MB
of the log and the newest 5,000 request ids, kept incrementally (a query seeks, it does not
rescan the file). Successful queries are not themselves audited.

`GET /v1/audit/verify` walks the whole file once (20 s budget, one at a time) and returns
only `{"ok": bool, "events": n, "first_bad_seq": n|null}`; `first_bad_seq` is the first
record that does not chain from its predecessor (an edited record is reported as its
successor). Tail truncation is still undetectable from the file alone.

Whitelist (output field from the recorded field; every event also has `seq`, `ts`, `event`,
`request`):

| Event | Fields returned |
|---|---|
| `requested` | names, mode, source, peer, method, url, argv, op, field, ssh_kind, fingerprint, script_paths, script_sha256, script_sizes, script_markers (env scripts: never any text), host_fp, host_name, claimed_dest, suggested_dest |
| `rejected` | names, mode, source, peer, url, reason (already returned to the client) |
| `approved`, `denied`, `expired` | channel (dashboard, push, ha, link or null), approver (null for policy) |
| `failed` | error_class (release_failed, timeout, tls, dns, connection, vault, other), channel, approver |
| `secret_read` | secret, vars (variable names) |
| `delivered` | kind |
| `http_executed` | upstream_status, response_bytes, duration_ms |
| `http_failed` | error_class |
| `stored` | names, op, field, duration_ms |
| `ssh_signed` | fingerprint, host_fp, host_name, claimed_dest |
| `auth_failed` | peer, method |
| `bad_request` | peer, error (the message the broker already returned to the agent) |
| `discovery` | peer, host, found (names) |
| `catalog_loaded` | count, invalid_count (not names) |
| `backend_ready` | duration_ms |
| `backend_closed` | idle_seconds (bw backend idle logout) |
| `store_unlocked`, `store_reloaded`, `store_written` | items (a count) (local backend) |
| `store_locked` | idle_seconds (local backend idle drop) |
| `store_unlock_failed` | reason (`wrong_key`, `key_missing`, `corrupt`, `unsupported`, `not_found`) |
| `store_rekeyed` | wraps (a count; `change-key` / `rotate-dek` while the broker runs) |
| `catalog_error`, `backend_error` | envelope only (no fields) |

Residual signals the agent can still infer: a decision with `channel` null is a policy
approval, the time between `requested` and `approved` is milliseconds for one, and `denied`
or `expired` mean a human was asked (the agent also learns that from its own request status).

## Security notes

Two reports against the 2026-10 tree, what they were, how they are fixed, and what remains. The tests named
here are in `tests/test_leak_regression.py`, `tests/test_destination_guard.py` and
`tests/test_self_approval_chain.py` (the last runs, and fails, on a tree without the fixes).

### 1. A credential value returned in an error message

**Issue.** `http.client` puts the filled-in header value or path in the text of the exception it raises
for a request it cannot send (`ValueError`, and `InvalidURL`, which is not a `ValueError`). The broker
repeated `str(e)` as `release failed: ...` in the agent's answer, the audit log and the history. An agent could
make a header or path that breaks the request once the credential was substituted (a CRLF in the template, a
space in the path, the placeholder used as the port) and read the credential back, while the approval card
showed only the method and URL.

**Fix.**
* Exception text is never kept. The release/exchange path turns an exception into a **fixed label** from a closed
  set (`timeout`, `tls`, `dns`, `connection`, `invalid request`, `vault`, `destination not allowed`, `other`;
  `secret_broker/errclass.py`) at every settle point (human approved, policy auto, timed grant / Always, SSH rule,
  sessions, plans). Every settle point catches `Exception`, so nothing escapes the handler and the request always
  settles. Notification failures are the fixed text `could not notify`. The raise is made outside the `except`
  block, so no exception chain carries the original text.
* **Template checks at creation** (`secret_broker/httpcheck.py`): a C0 control character, DEL, CR, LF or NUL in
  a header name, value template or the URL; whitespace or non-ASCII in the URL or in a header name; a malformed
  `{{ }}` (anything but a name with at most one space each side); and any placeholder in the scheme or authority
  (so a value can never choose the host or port) are refused with one generic sentence that does not echo the text.
  A space inside a header value stays legal.
* **Filled-value checks** just before sending: a filled URL keeps its template's authority and holds no control
  character, whitespace or non-ASCII; each filled header is a token name with a printable-ASCII value. Anything else
  is `release failed: invalid request`, charged like any filled request, with no value in any output.
* The client `asb` prints broker error text through a filter (printable ASCII, long token-like runs replaced).
  The broker no longer sends exception text, so this is defence in depth; the client holds no secret values and
  cannot mask by value.

**Where exception text still appears, and why it is safe** (the full table is in the PR notes; the rules):
validation errors built only from the agent's own input (the 400 `error` of a rejected create, `rejected` log
reasons); fixed sentences of the session, plan and guidance modules; operator-side logs of backend list/write
failures (no credential value is in flight on those paths, and the agent's audit view drops those fields); the
operator CLIs on the operator's terminal.

**Residual risk.** A new code path that formats an exception into agent-visible text would reintroduce the bug:
the regression tests inject hostile values through http, policy auto, sessions and plans and look for the secret
in every output, but only for the paths they cover. Upstream *responses* are masked by exact match as before
(a transformed secret echoed back is not caught).

### 2. An agent approving its own requests

**Issue.** An agent could (a) create a credential with no tap (`store` defaults to auto and rates low), (b) name
`127.0.0.1` in `allowed_hosts` (nothing refused loopback, ports or private addresses), (c) call the broker's own
approval listener, which trusted the identity header from any peer when `approval_trusted_peers` was unset, with
the approver's username (visible to the agent as `approver` in `/v1/audit`), and (d) read the CSRF token (bound
only to the user, never rotated) out of the page and then POST `/decide` for anything, including Always grants.

**Fix** (each layer alone breaks the chain):
* **One destination guard** (`secret_broker/destguard.py`) for every outbound call made for an agent (http,
  sessions, plans): the host name is resolved once (all A and AAAA records) and the call is refused if **any**
  address is loopback, link-local (169.254.0.0/16 including 169.254.169.254, fe80::/10), unspecified,
  multicast, 0.0.0.0/8, an IPv4-embedding form of those (IPv4-mapped, 6to4, NAT64, IPv4-compatible, Teredo), a cloud
  metadata address, any address of a local interface, or inside `destination_deny_cidrs`. The broker's own
  listener ports (the configured `client_port`/`approval_port` and the real bound ports) are refused on any private
  or own address. The connection is made to the **validated IP** and TLS keeps SNI and certificate checks on the
  original host name, so a second DNS answer (rebinding) is never used. Redirects are never followed and no
  environment proxy is used. The refusal is the fixed `destination not allowed`; no address is echoed. RFC 1918 and
  other LAN ranges stay allowed.
* **Validation time.** Credentials created through `store` or credential requests cannot list `localhost`,
  `localhost.localdomain`, `ip6-localhost`, `metadata.google.internal`, a dotless name, a loopback / link-local /
  unspecified / own address or a non-canonical IP spelling (`2130706433`, `0x7f.1`, `0177.0.0.1`). Human-edited
  catalog entries keep working unless they name one of those (the host is dropped and `dest_guard_config_error`
  is logged). ONE rule (`destguard.entry_allows`) decides host and port everywhere (http, session open and calls, plan
  submit and calls, and the connection itself): a bare `host` entry allows a name on any port and an IP literal on 80/443;
  a `host:port` entry allows exactly that port (a name with only `host:port` entries is limited to those ports). Session
  open and plan submit also run the guard's static host check. `ip_literal_any_port: true` (migration aid, default off,
  startup WARNING) lets a bare IP-literal entry of a human-managed catalog entry match any port, e.g. live
  `allowed_hosts: ["10.0.1.175"]` for InfluxDB on :8086; entries created by store / credential requests (they carry a
  `created` stamp) never do, and loopback, own addresses, the listener ports and `own_ports` stay refused.
* **Approval listener trust.** Loopback and the broker's own addresses are never trusted. The listener fails
  closed unless `approval_trusted_peers` and/or `approval_proxy_secret_file` is set (see Setup, "Upgrading"):
  an RFC 1918 peer is no longer enough, because the agent's own VM is usually inside such a range.
  `approval_trust_any_peer: true` restores the old behaviour (loud warning). The Docker bridge gateway is not
  trusted unless listed.
* **Guard refusals look like failures.** An agent sees a refused destination as `connection` (HTTP, plans,
  sessions); the real reason (`destination not allowed`) is the `reason_class` of the operator-only `http_failed`
  audit event, so a call cannot be used to probe which addresses the broker will reach. (Timing still differs
  from a real connect failure.) `own_ports` adds listener ports for published-port setups. Also blocked: IPv4-mapped
  and SIIT forms as raw IPv6, `64:ff9b:1::/48`, ISATAP-embedded addresses, 192.0.0.192 (Oracle), 168.63.129.16 (Azure).
* **Header rules.** ONE list (`httpcheck.FORBIDDEN_HEADERS`) is shared by plain http, sessions and plans: `Host` (plain
  http allows it only when equal to the URL authority), `Range`, `If-Range`, `Accept-Encoding`, `Content-Encoding`,
  `Content-Range`, `Transfer-Encoding`, `TE`, `Connection`, `Upgrade`, `Via`, `Forwarded`, the method overrides, `X-Real-IP`,
  `X-Original-*`, `X-Rewrite-*`, `X-Forwarded-*`, `Proxy-*` and `X-Secret-Broker-*`. Plain http also refuses `Content-Length`
  and `Cookie`, and two spellings of one header. Sessions and plans additionally keep their allowlists. Error text echoed to the agent and
  to the `rejected` audit event is printable ASCII, at most 200 characters.
* **One masker** (`secret_broker/masking.py`) for http, sessions, plans and WebSocket frames, with and without `-o`
  (what counts as secret, binary bodies and downloads are in
  [Responses](#responses-one-masking-rule-binary-bodies-and-downloads)): each secret credential, cookie and capture
  value is masked in its raw, JSON-escaped (also with `\/`, `\uXXXX` in either case), URL-encoded (once and twice),
  HTML-entity, base32, hex, lower- and upper-case forms, base64 (standard and URL-safe, padded or not, of the value
  and of `Bearer `/`Token `/`Basic ` + value, at all three byte alignments) and per line of a multi-line value. Values
  under 8 bytes are never masked, in any spelling (so a `true` or `name` secret does not corrupt JSON). Text is matched
  case-insensitively and, when it holds `%` escapes, once more percent-decoded, on every connection method. Every form is used and
  found with plain `str.find` (overlapping spans are merged, then replaced in one pass). Beyond 200 values, 2000 forms,
  400000 summed form characters or 200000 occurrences in one response, the body is withheld whole (status and headers kept;
  the operator audit's `http_executed` says `masked_over_budget`), never partly masked. A leading partial secret (4+ characters, as after an honoured `Range`) is masked at
  the start of a body, as a trailing one is at the cut. A body is masked before it is cut to the limit
  (extra bytes are read for that), and a trailing prefix of a secret (4+ characters) at the cut is masked. Not
  caught: other encodings, a transformed secret. One
  trailing newline of a credential is dropped when it is placed in a URL or header. `Set-Cookie` is removed from
  plain http and plan responses (use a session). Request-details and cards replace bidi and zero-width characters
  for display only. Non-ASCII in URL and header templates is rejected by design (punycode hosts, `%C3%A9` in queries).
  Failure labels are spelled the same everywhere (`invalid request`, which only means a filled value broke the request).
* **CSRF cookie lifetime.** The cookie carries its issue time (signed); the server rejects it after 12 hours, and a request
  without a valid cookie is given a fresh one (rotation on login, on a navigation without the cookie and on expiry).
* **`asb` error text.** The client redacts any 20+ character token-like run in broker text. A credential name that long
  would be shown as `***`; it is not special-cased (that would need a local name cache).
* **Real client addresses.** `trusted_proxies` (client API only; `approval_trusted_proxies` is the approval listener's own
  list, and `client_ip` there is the walked address or the socket peer, never a raw header value) (CIDRs, default none): from those socket peers only, the audit
  `peer`/`client_ip`, all per-source limits and caps and the enrollment card's source use the first untrusted hop
  of `X-Forwarded-For` read from the right (a malformed header falls back to the proxy's address). It never feeds a
  trust decision; loopback and own addresses are ignored with a warning. The CSRF cookie nonce is re-issued when a
  request arrives without the cookie (a SameSite=Strict cookie is not sent on a cross-site navigation, so the first
  click from another site shows a freshly minted page; submits from that page work).
* **Client API gate.** With `trusted_proxies` set, the client API answers 403 `forbidden` to any socket peer outside
  it (before authentication and before enrollment), audits `client_peer_refused` (once a minute per peer, operator
  only), and serves `GET /healthz` (`ok`, or 503 `stuck` while the watchdog sees a hang) to loopback / own addresses only. `client_api_allow_direct: true` opts out
  with a startup warning. The check uses the real peer; also restrict the published port at the host firewall.
* **Defence in depth.** Every outbound call carries `X-Secret-Broker-Egress: 1` (the agent cannot remove or set
  it); both listeners answer 403 to any request that has it. The CSRF token is derived from the user **and** a
  server-issued HttpOnly, SameSite=Strict cookie nonce (set on the first dashboard GET, bound to the user,
  `Secure` when `approve_base_url` is https), and a POST needs both; a token scraped from a page body is useless
  without the cookie. The agent's `/v1/audit` view shows `approver: "human"` (or null for policy), never the username.

**Test-only switch.** The test suite keeps using `127.0.0.1` stubs through
`destguard.allow_loopback_for_tests()` (Python API only; there is no config key and a config key of that name is
ignored) and an injectable `dest_guard=` argument of `Broker`.

**Residual risks.**
* The guard decides on addresses the broker can see. Names that resolve differently from the broker than from
  the agent's host, or private services on RFC 1918 addresses that must be reachable, remain reachable by design:
  anything the operator allows with a credential can be called once a human approves it.
* The broker's own listener is also reachable on the Docker host's LAN address; this is covered by the port rule
  only for the ports it listens on (`client_port`, `approval_port` and the bound ports). A different service on
  the same private host is not protected.
* A credential named by the operator for an internal admin API gives an approved call everything that API allows.
* The SSO proxy is still trusted. If it reaches the listener from an address inside `approval_trusted_peers`
  and an agent can make *that* address call the listener, the identity header is believed.
* Several POST endpoints (`/push/decide`, `/presence`, `/push/event`) rely on `X-Requested-With`, JSON content type
  and same-origin checks rather than the CSRF cookie; they need the identity header, so the peer rule and the
  egress marker are what protect them from the broker's own calls.
* The unrestricted `approval_trust_any_peer: true` setting removes the peer layer; the destination guard and the
  marker still stand.

## Threat model, honestly

- **Protects against** an agent (or prompt injection steering it) using
  credentials without you noticing: every use is approved or explicitly
  allow-listed, and logged somewhere the agent cannot rewrite.
- **Does not protect against** an agent that already has other credentials to
  your SSO provider, vault, or notification service (e.g. an admin API token in
  its home directory): those bypass the gate. Move them behind the broker.
- **env mode is advisory** (see above). Prefer `http` mode. With `approval: allow`
  (default `auto_modes` includes `env`), an env request that is rated within
  `risk.auto_approve_max` and has visible scripts is released to the requesting
  machine without a prompt; an Always or timed env standing approval does the same.
- **Credential requests are a prompt-injection surface.** A page or document an agent reads can talk it into
  asking you for a credential. The design assumes that: the request carries no value; its purpose is shown as
  untrusted text; the entry form exists only behind your SSO, CSRF and same-origin checks, so you always
  start the paste; hosts are required so a pasted token cannot be sent anywhere; the stored item still asks
  on every use; nothing is stored without your submit. It cannot stop you typing a secret you should not.
  Treat an unexpected card as a possible injection and deny it.
- **Client credentials.** A per-client secret is a bearer token: whoever holds `client.json` is that
  client, until you revoke it. A leak is revoked for one machine, not all; it does not protect
  against malware on the enrolled machine. The enrollment endpoint is the only unauthenticated
  path; its worst case is a few pending cards and notifications within the caps, and an approval
  needs you to match the code. An attacker who can race a pending enrollment gains nothing unless
  you approve a card you did not start. Rate limits are per socket address, so behind a proxy they
  are global. There is no shared key: every request is made with one enrolled client's own credential.
- **The Credentials tab shows values to you.** Anyone signed in to the approval site as the allowed user can
  press Show and read a credential's value, as in the Vaultwarden web UI; each view is in the audit log (by name,
  never the value). The approval site is as sensitive as the vault itself: keep its SSO behind a strong second
  factor, and do not leave it open on a shared screen. Agents still have no path to a value: the routes exist
  only on the approval port, behind SSO, the CSRF cookie and the Origin check.
- **Plans** are one human approval for a deterministic list of calls with an absolute deadline; they do not
  stop what an approved call does at the target. See [Plans](#plans-task-scoped-grants-for-unattended-jobs).
- **HTTP sessions are standing permissions.** Approving a session lets that client make any call inside its hosts,
  methods and call cap, without asking, until a deadline that nothing can move. Read the card's methods
  (POST, PUT, PATCH and DELETE change things) and hosts as the worst case, keep the time short, and revoke on the
  Clients tab if in doubt. See [HTTP sessions](#http-sessions-multi-step-flows-with-one-approval).
- **The broker is not a proxy for itself.** Outbound calls are refused to loopback, link-local, the broker's own
  addresses and listener ports, and a credential cannot be created for them (see Security notes). A LAN service
  an operator allows is reachable by an approved call.
- **Failure text is a label.** A failed call tells the agent only a class (timeout, tls, dns, connection, invalid
  request, vault, destination not allowed, other); the cause stays in the operator's own logs and reproduction.
- Output masking is exact-match; a program that transforms a secret before
  printing it (base64, splitting) defeats it.

