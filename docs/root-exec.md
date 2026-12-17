# Running commands as root with approval (`asb sudo`, `asb-root-exec`)

An agent that needs root runs `asb sudo -- COMMAND ARGS...`. A small compiled helper, `asb-root-exec`,
asks the broker; you read the exact command; only if you approve does the helper run it.
No account password exists anywhere. The design and what it does not protect against are in
[proposals/root-exec.md](proposals/root-exec.md); the broker's side (request mode `sudo`) is in
[reference.md](reference.md#root-commands-request-mode-sudo-proposal-docsproposalsroot-execmd).

## How it fits together

    agent --> asb sudo -- CMD...
                 |--> broker: a single-use ticket, with the agent's own key (so the agent can follow the request)
                 `--> sudo -n /usr/local/sbin/asb-root-exec --ticket T -- CMD...   (the one passwordless sudoers rule)
                          `--> broker (its own enrolled client key, readable only by root)
                                 you get a push / approver-app banner and approve the exact command on the approval page
                          `--> exec CMD as root: clean environment, fixed PATH, no shell

The helper asks the broker itself, with a key the agent cannot read, so the agent cannot approve its
own request or replay an old one. If the broker is down, denies, or does not answer in time, nothing runs.

While it waits the helper prints `waiting for your approval of request ID (expires in 5 min; ...)`. Because the
request is made with the helper's key, the agent's own `asb audit` would not show it; the ticket fixes that: the
broker stamps the request's audit events with the agent's client too, so `asb audit --request ID` shows the request,
a refusal and its reason, and the outcome. The ticket decides nothing (reference.md, "Root commands"). A helper or
broker older than this feature simply works without it.

## For agents

Use `asb sudo -- /full/path/cmd args` whenever you need root on the machine you are running on. Do not use root SSH
(`asb exec ... --user root` to this machine), plain `sudo`, or ask the human for a sudo password. It waits up to the
broker's `sudo.ttl_s` (5 minutes by default) for the human, so run it with a tool timeout longer than that or in the
background. Exit 4 (denied) and 5 (expired) are final: stop and tell the human what you needed. Exit 10 means the
helper refused locally (not on the allow-list, or an unsafe file): nothing was sent; tell the human which program you
need. To change a file under `/etc`, write the new version in your own directory and copy it with an allowed program:
`asb sudo -- /usr/bin/install -m 0644 -o root -g root ./x.conf /etc/x.conf` (or `cp`, `tee`, `sed -i`).

## Install (once per machine, as root)

1. **Install the helper.** Each release has `asb-root-exec-linux-amd64.tar.gz` and `-linux-arm64.tar.gz`, each
   with a `.sha256`. Download, check and install it as shown in
   [install.md](install.md#3-asb-root-exec-the-root-helper-optional-linux-only), or build it yourself (Rust 1.88 or
   newer):

       cargo build --release --locked -p asb-root-exec
       sudo install -o root -g root -m 0755 target/release/asb-root-exec /usr/local/sbin/asb-root-exec

   `/usr/local`, `/usr/local/sbin` and every directory above must be owned by root and not writable by
   group or others (the defaults on a normal system). The helper checks this about itself at every start
   and refuses to run otherwise.

2. **Give the helper its own broker client.** Run `asb enroll` as root (it uses root's config, not
   yours), approve it in the broker's Clients tab, then copy the result:

       sudo asb enroll --name "$(hostname)-root-exec"
       sudo install -d -o root -g root -m 0755 /etc/secret-broker
       sudo install -o root -g root -m 0600 /root/.config/secret-broker/client.json /etc/secret-broker/root-exec.json

   The file must be mode 0600 and owned by root, or the helper refuses to read it.

   **Then say which programs it may run.** Out of the box it runs **nothing**: with no policy keys the
   allow-list is empty. Add `mode` and `allow` to the same file (root edits it; the agent cannot):

       sudo python3 - <<'PY'
       import json
       p = "/etc/secret-broker/root-exec.json"
       c = json.load(open(p))
       c["allow"] = ["/usr/bin/systemctl", "/usr/bin/journalctl", "/usr/bin/id"]
       json.dump(c, open(p, "w"), indent=2)
       PY

   `allow` is a list of absolute **real** paths: the file that actually runs. A command typed as `systemctl`
   or invoked through a symlink resolves to its real file first, and that file must be in the list exactly. An
   entry that is itself a symlink (or has `..` or `//` in it) makes the helper refuse to start and prints the real
   path to list instead (`/usr/bin/python3` is usually a link: list `readlink -f /usr/bin/python3`). This is on
   purpose: if a link were accepted it would silently allow whatever it points to, and for a multi-call program
   such as busybox or uutils `coreutils`, listing the link `id` would allow every applet, since they take the
   applet name from the first argument. Listing a multi-call binary allows all of its applets, so don't. An
   entry for a program that is not installed is kept and matches nothing. `"mode": "allowlist"` is the default.

   **To allow every program instead,** set `"mode": "allow_all"` (it must be written; there is no way to get it
   by omission, and a misspelled `mode` makes the helper refuse to run, not fall back). `allow` is then ignored.
   Only the allow-list is lifted: every check under "What the helper does and refuses" still applies (a program
   the agent could rewrite, the script rules, refusing wrappers, your approval for every command). Prefer an
   allow-list: with `allow_all`, each approval card is the only thing deciding what root may run.

3. **Allow it on the broker.** Note the new client's id (the Clients tab shows it, like `c-1a2b3c4d`) and add
   it to the broker's config (off by default; see reference.md):

       "sudo": { "enabled": true, "clients": ["c-1a2b3c4d"] }

   Only listed clients can make root requests; the agent's own client should **not** be listed.

4. **Add the one sudoers rule** (`sudo visudo -f /etc/sudoers.d/asb-root-exec`), naming your agent's user:

       ryan ALL=(root) NOPASSWD: /usr/local/sbin/asb-root-exec

   This is the only passwordless rule needed. Do not add `SETENV`, and do not allow arguments to be
   edited by wildcards: the helper takes the whole command after `--`.

5. **Try it.** With `/usr/bin/id` in `allow`, `asb sudo -- /usr/bin/id` should send an approval card (a "Root
   command requested [HIGH]" push and an approver-app banner, both opening the card); approve it and it prints
   `uid=0(root)...`; deny it and it exits 4. A program that is not allowed is refused at once (exit 10) without
   sending anything for approval. If nothing reaches you, see "When nothing reaches you" below.

## A starting allow-list for routine admin

A list that covers disk growth, packages, services, logs and editing files under `/etc`. Every entry must be the real
path on your machine, so build the list from `readlink -f` rather than copying paths:

    sudo python3 - <<'PY'
    import json, os, shutil
    p = "/etc/secret-broker/root-exec.json"
    want = ["id", "growpart", "resize2fs", "xfs_growfs", "lsblk", "apt-get", "apt", "dpkg", "systemctl",
            "journalctl", "install", "cp", "mv", "tee", "sed", "mkdir", "chown", "chmod", "ln"]
    found = [os.path.realpath(shutil.which(c, path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"))
             for c in want if shutil.which(c, path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")]
    c = json.load(open(p))
    c["allow"] = sorted(set(c.get("allow", []) + found))
    c.pop("mode", None)          # back to an allow-list if allow_all was set
    json.dump(c, open(p, "w"), indent=2)
    print("\n".join(c["allow"]))
    PY

On Ubuntu 24.04 that gives `/usr/bin/apt`, `/usr/bin/apt-get`, `/usr/bin/chmod`, `/usr/bin/chown`, `/usr/bin/cp`,
`/usr/bin/dpkg`, `/usr/bin/growpart`, `/usr/bin/id`, `/usr/bin/install`, `/usr/bin/journalctl`, `/usr/bin/ln`,
`/usr/bin/lsblk`, `/usr/bin/mkdir`, `/usr/bin/mv`, `/usr/bin/sed`, `/usr/bin/systemctl`, `/usr/bin/tee`,
`/usr/sbin/resize2fs`, `/usr/sbin/xfs_growfs`. What each costs you to read on a card:

- `cp`, `mv`, `install`, `tee` and `sed -i` can overwrite any file, including `/etc/sudoers` and this helper's config.
  Read the destination on every card. That is the price of "editing /etc files"; leave them out if you would rather
  make such edits yourself.
- `apt`/`apt-get` run package maintainer scripts as root: approve only packages you recognise. Agents should pass
  `-y` (there is no interactive terminal).
- `systemctl` can start any unit, including one the agent wrote under `/etc/systemd/system` with `cp` first.
- Leave out shells and interpreters (`bash`, `python3`), editors, `find`, `env` and `docker`: each can run anything
  and the card shows only its text.

`"mode": "allow_all"` stays available for when you would rather judge every card on its own.

## When nothing reaches you

The helper says `waiting for your approval of request ID` only after the broker accepted the request (202), so it
reached *a* broker. If you get no push, no approver-app banner and nothing on the dashboard:

1. **Is the helper talking to the broker you use?** `sudo python3 -c 'import json; print(json.load(open("/etc/secret-broker/root-exec.json"))["url"])'`
   must print the same URL as `url` in your own `~/.config/secret-broker/client.json` (the client API, not the
   approval page). A helper set up against another or an older broker files its requests there, where nobody is
   notified.
2. **Is its client the one on `sudo.clients`?** The Clients tab lists the helper's client (enrolled as
   `HOSTNAME-root-exec`); its id must be in `sudo.clients`. A client that is not listed is refused at once, and the
   helper prints the client's name and id to add.
3. **Is the broker the one that answered?** With a current helper and `asb`, `asb audit --request ID` (from the
   agent's machine) shows the request if, and only if, this broker has it.

## What the helper does and refuses

- Runs only programs the admin allowed (`allow` in `/etc/secret-broker/root-exec.json`, or `"mode": "allow_all"`).
  The check is on the resolved real file and happens before the broker is asked, so a disallowed command never
  reaches the approver.
- Resolves the command's first word before asking, and shows you the **file that will actually run**:
  symlinks are followed first, so a link in a place the agent can write (`~/ls` pointing at `/bin/rm`)
  appears as `/bin/rm`, never as `ls`. That path is also the process's `argv[0]`, so multi-call binaries
  that choose their behaviour from the name they were started under (busybox applets) do not work through
  an alias; call the real binary. A bare name is
  looked up only in `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, never the caller's PATH.
- Refuses (exit 10, **without contacting the broker**) unless the file, and every directory above it, is
  owned by root and not writable by group or others. Running something the agent could rewrite as root
  would be a way around the approval, so a script in `~/bin` is refused by design.
- For an interpreter (`sh`, `bash`, `python3`, `perl`, `ruby`, `node`, `php`, ..., including versioned names such
  as `python3.11`) it allows exactly two forms and refuses everything else, before contacting the broker:
  - `INTERP SCRIPT [ARGS...]`: SCRIPT is the **first** argument (not an option) and an existing file owned by
    root, closed to group and other writes, with the same for every directory above it. The agent could
    otherwise rewrite it after you approved the card. You are shown, and the interpreter runs, SCRIPT's
    **resolved real path**, so a symlink cannot show one file and run another. Any later argument that names an
    existing file must be trusted the same way, and is shown and run as its resolved path: a runner such as
    python's `pdb` or `cProfile` executes its argument as code, so a file argument is not just data. To give a
    root command an agent-owned data file, copy it somewhere root owns first.
  - `INTERP -c CODE [ARGS...]` (or the interpreter's one exact inline flag: `-e` for perl and ruby, `-r` for php,
    ...): the code is in the command you read, and must be the very next word (one starting with `-` or `+` is
    refused: shells keep parsing options after `-c`). For shells and Python every word after the code is a plain
    argument. Perl, Ruby, Node, PHP and the like keep parsing switches after the code (`perl -e CODE -MEvil`), so
    for them any later word starting with `-` is refused.
  A lone `--version` or `--help` is allowed. Any other option before the script is refused (`-m`, `-r`, `-i`, `-s`,
  `--rcfile`, `-lc`, ...), as are `-` (also as the inline code), a missing file and an interpreter with no script:
  each of those loads or reads something the card does not show. This is a grammar, not an option parser, on purpose: parsing every
  interpreter's command line cannot be done reliably. Use `bash -c '...'` rather than `bash -lc '...'`.
- **Wrapper commands** (`env`, `nice`, `timeout`, `xargs`, `su`, `busybox`, `taskset`, `setpriv`, `systemd-run`,
  `ssh`, `gdb`, `valgrind`, ...) are refused: they start a command the helper cannot see. Run that command
  directly. The list is a denylist and cannot be complete: a launcher that is not on it is only as safe as its
  card.
- Looks again after you approve (the program and the script) and refuses if anything is no longer what you were
  shown.
- Runs the command with no shell, in the working directory it inherited (it never changes directory by
  path after you approve, so the directory you were shown cannot be swapped underneath it), and only `PATH`, `HOME=/root`, `USER`, `LOGNAME`,
  `LANG` and `TERM` (plus `SUDO_USER` for information). Nothing else of the caller's environment survives.
  `umask` is 022. It disables core dumps and ptrace of itself while it holds the broker key.

## Exit codes

The command's own, or: `2` usage, `3` broker unreachable or refused the request, `4` you denied it,
`5` it expired unanswered, `10` refused locally (not on the allow-list, unsafe file, config, directory or binary), `11` approved
but the command could not be started.

## Limits to know about

- You approve the **text** of a command. `bash -c '...'`, an editor, `make` or a package manager do more
  than their name says, so read those cards closely.
- With an allow-list, the programs that can run are the ones you chose, and the script rules below apply to any
  interpreter you allowed. Under `allow_all` there is no such choice, and the following limits matter more.
- The script check covers only programs it knows are interpreters. Anything else that can run other commands or
  read files (`find -exec`, `git`, `make`, editors, pagers, `awk -f`, `cp` of a file the agent can change) is as
  powerful as its text and is **not** checked: you approve names, not contents. What a trusted script itself runs,
  sources or imports is also its own business. Interpreters such as `python3` may load modules from the current
  directory, which the agent controls: run root commands from a directory only root can write to when that
  matters. Put anything root should run in a root-owned location whose every parent directory is also root-owned
  and not writable by group or others (check with `namei -m /path/to/script`). `/opt` is group-writable on some
  systems, for example GitHub's hosted runners, and the helper will refuse a script under it.
- v1 runs as root only (no `-u USER`), has no interactive terminal handling beyond inheriting stdio, and
  never auto-approves: the card offers Approve and Deny only, never a timed grant or an "Always" (the broker refuses
  one, 400, and claims nothing). The allow-list is the standing decision about what root may run; each card is the
  decision about this one command.
- Linux only.

## Testing it without trusting a real machine

`tests/e2e_root_exec/run.sh` builds a throwaway container (Debian, real root and sudo, an unprivileged `agent` user),
installs the helper root-owned with the one sudoers rule, starts the real broker in it, and drives the real `asb`
client as `agent`. A simulated approver approves or denies through the approval page's HTTP endpoint. It checks, among other
things, that an approved command runs as uid 0, a denial runs nothing, a program not on the allow-list never reaches
the approver, the agent cannot read the helper's key or use sudo for anything else, and a script the agent wrote is
refused. Nothing on your machine changes: no host mounts, not privileged, no Docker socket, and the container is
removed afterwards. CI runs the same driver on a disposable runner. The driver edits `/etc` and creates a user, so
it refuses to start unless `ASB_E2E_DISPOSABLE=1`, which only the container and CI set.
It cannot test `systemctl` and other things that need systemd, which a container does not have.

### Do the tests catch a broken helper? (`tools/mutation_check.py`)

Passing tests only help if they fail when the code is wrong. `python tools/mutation_check.py` breaks one
security-critical line at a time in a throwaway copy of `HEAD` (the allow-list check, the trust checks, the
post-approval re-checks, the notification-button protections, ...) and reports which breakages the tests notice.
Run it before changing that code. `SURVIVED` means no test pins that behaviour; `BAD-ANCHOR` means the line moved and
the entry needs updating. It takes a few minutes and needs `cargo`; the one mutation only the container test can catch runs that test when
`docker` is available and is reported as skipped (not failed) when it is not.
