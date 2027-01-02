# Installing from a release

A release ([releases page](https://github.com/rgregg/agent-secret-broker/releases/latest)) has five pieces. You
install them on different machines, and you may not need all of them:

| Piece | Where it goes | Files on the release | Needed? |
|---|---|---|---|
| **The broker** (server) | One server with Docker | none: a container image, `ghcr.io/rgregg/agent-secret-broker` | Yes, once |
| **`asb`**, the command line | Every machine where an agent runs | `asb-<platform>.tar.gz` (+ `.sha256`), `asb.rb` | Yes |
| **`asb-root-exec`**, the root helper | Linux machines where an agent may run commands as root (`asb sudo`) | `asb-root-exec-linux-<arch>.tar.gz` (+ `.sha256`) | Optional |
| **ASBApprover**, the macOS menu bar app | The Mac where *you* approve (not one where agents run) | `ASBApprover-macos.zip` (+ `.sha256`), `appcast.xml` | Optional |
| **ASB Approver for Linux**, the GNOME tray app | The Ubuntu desktop where *you* approve (not one where agents run) | `asb-approver_<version>_<arch>.deb` (+ `.sha256`), and the apt repository: `Packages`, `Packages.gz`, `Release`, `InRelease`, `Release.gpg`, `asb-approver-archive-keyring.asc`/`.gpg` | Optional |

`<platform>` is `linux-amd64`, `linux-arm64`, `macos-arm64` (Apple silicon) or `macos-amd64` (Intel). `asb.rb` is
the Homebrew formula (also published to the `rgregg/tap` tap), `appcast.xml` is the Mac app's update feed, and the
apt repository files are what `apt` reads for the Linux app; you don't download any of them by hand.

Install the broker first: every other piece needs its URL.

**Verify every download** against the `.sha256` file next to it, as each section shows. The checksum files come
from the same release, so this catches a corrupted or swapped download, not a compromised release.

Below, `TAG` is the release you install, e.g. `v0.6.1`, and `BASE` is that release's download URL:

    TAG=v0.6.1
    BASE=https://github.com/rgregg/agent-secret-broker/releases/download/$TAG

(`https://github.com/rgregg/agent-secret-broker/releases/latest/download` always points at the newest release.)

## 1. The broker (server)

The broker runs from the container image. A release publishes it under these tags:

| Tag | Example | What it is |
|---|---|---|
| `X.Y.Z` | `0.6.1` | Exactly this release (recommended) |
| `X.Y` | `0.6` | The newest release in that line |
| `stable` | | The newest release (what the [quick start](quickstart.md) uses) |
| `sha-<commit>` | `sha-3b7adf5` | One exact commit; every push to `main` gets one too |
| `latest` | | The newest commit on `main`, released or not |

Every tag is built for `linux/amd64` and `linux/arm64` (from the release after 0.14.0).

The fastest way to run it is the [quick start](quickstart.md): one compose file, the encrypted local store, HTTPS
and sign-in from a bundled Caddy. Set-up with a vault and your own SSO proxy, step by step: [setup.md](setup.md). Use
`image: ghcr.io/rgregg/agent-secret-broker:0.6.1` in its compose file. To upgrade, change the tag and recreate the
container, then check that `asb status` shows the new `version` ([setup.md](setup.md#upgrading),
[deploy.md](deploy.md)). Compose only notices a new image if the tag changed, so pulling an unchanged tag
redeploys the same build.

## 2. `asb`, the command line (every agent machine)

**With Homebrew** (macOS or Linux):

    brew install rgregg/tap/asb
    brew upgrade asb            # later

**Or from the release archive:**

    P=linux-amd64               # or linux-arm64, macos-arm64, macos-amd64
    curl -fsSLO "$BASE/asb-$P.tar.gz" -O "$BASE/asb-$P.tar.gz.sha256"
    sha256sum -c "asb-$P.tar.gz.sha256"           # macOS: shasum -a 256 -c "asb-$P.tar.gz.sha256"
    tar -xzf "asb-$P.tar.gz"
    mkdir -p ~/.local/bin && install -m 0755 asb ~/.local/bin/asb
    asb version

Make sure `~/.local/bin` is on `PATH`. The binary isn't signed for macOS. `curl` doesn't mark files as
downloaded, so it runs as is. If you downloaded it with a browser, run `xattr -d com.apple.quarantine asb` first.
To upgrade, repeat with the new `TAG`. `asb` tells you (on stderr, at most once a day) when the broker expects a
newer version.

A machine that still runs the old Python `asb` (a copy of `client/asb` from before January 2027, or a symlink to
one in a git checkout) should switch to the binary. First remove the old file or symlink (`command -v asb` shows
where it is; a dangling symlink shows nothing, so also check `ls -l ~/.local/bin/asb /usr/local/bin/asb`). Then
install the binary as above (or with Homebrew), and run `asb version`: it must print a version line, and
`command -v asb` must name the binary you installed. Its `client.json` works unchanged, so it needs no new enrollment.

**Then connect the machine to the broker.** Each machine gets its own key, and nothing is copied by hand:

    asb enroll --name build-box --url https://asb-api.example.com

It prints a code. On the approval page, approve the card only if it shows the same code and you started it.
[cli.md](cli.md#several-machines-and-several-users) has the details. Check it with `asb list` (no approval
needed), then tell your agents about it with `asb agent-setup`
([cli.md](cli.md#teaching-an-agent-to-use-it)).

## 3. `asb-root-exec`, the root helper (optional, Linux only)

Only for machines where an agent should be able to run commands as root, each one approved by you
(`asb sudo -- COMMAND`). How it works and what it refuses: [root-exec.md](root-exec.md). Install it as root:

    A=amd64                     # or arm64
    curl -fsSLO "$BASE/asb-root-exec-linux-$A.tar.gz" -O "$BASE/asb-root-exec-linux-$A.tar.gz.sha256"
    sha256sum -c "asb-root-exec-linux-$A.tar.gz.sha256"
    tar -xzf "asb-root-exec-linux-$A.tar.gz"
    sudo install -o root -g root -m 0755 asb-root-exec /usr/local/sbin/asb-root-exec

It must be at exactly `/usr/local/sbin/asb-root-exec`, owned by root, in directories that only root can write.
It checks this every time it starts, and refuses to run otherwise. Installing it does nothing by itself.
Continue with [root-exec.md](root-exec.md#install-once-per-machine-as-root) from step 2, which covers:

- the helper's own broker client;
- the programs it may run (none by default);
- allowing it on the broker;
- the one sudoers rule.

To upgrade, install the new file over it the same way.

## 4. ASBApprover, the macOS approver app (optional)

A menu bar app for the Mac where you approve. It shows pending requests with banners and Approve and Deny
buttons. Don't run agents on that Mac: anything running as you there can act as the app.

    curl -fsSLO "$BASE/ASBApprover-macos.zip" -O "$BASE/ASBApprover-macos.zip.sha256"
    shasum -a 256 -c ASBApprover-macos.zip.sha256
    ditto -x -k ASBApprover-macos.zip /Applications

Release builds are signed with Developer ID and notarized, so they open normally. Before the app can sign in,
the broker needs an `approver_api` block and your identity provider needs a client for the app. Both are in
[macos/ASBApprover/README.md](../macos/ASBApprover/README.md#configure-the-broker).

To sign in, type the broker's address: the approval site you open in a browser, or the client URL agents use (the
`url` in `~/.config/secret-broker/client.json`). With the approval site's address, the app looks up the client URL
there, after you sign in to that site in the browser. That needs `approver_api.api_url` set to the client URL in
the broker config; without it, type the client URL.

**Open broker** (in the popover and the right-click menu) opens the broker's web page in your browser, whether or
not anything is waiting.

**Updates install themselves.** Once a day the app reads the newest release's `appcast.xml`, downloads the new
zip and installs it. It only installs a zip signed with the project's update key and built by the same
Developer ID team. You never reinstall by hand.

## 5. ASB Approver for Linux (optional)

A tray app for GNOME on Ubuntu 24.04 or later (amd64 or arm64), for the desktop where you approve. It shows pending
requests, posts notifications with Approve and Deny, and keeps its sign-in in your keyring. Don't run agents on
that computer: anything running as you there can act as the app and read its token from the keyring.

Each release is also an apt repository, so add it once and updates arrive with your other packages (Software
Updater, or `sudo apt upgrade`):

    sudo install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://raw.githubusercontent.com/rgregg/agent-secret-broker/main/crates/asb-approver/packaging/asb-approver-archive-keyring.asc \
      | sudo tee /etc/apt/keyrings/asb-approver.asc > /dev/null
    gpg --show-keys --with-colons /etc/apt/keyrings/asb-approver.asc | grep -x 'fpr:::::::::824DB81B5C318063C36D3D6E589D4E4EA9364444:' \
      || { echo "wrong key: do not continue"; sudo rm /etc/apt/keyrings/asb-approver.asc; }
    sudo tee /etc/apt/sources.list.d/asb-approver.sources > /dev/null <<'EOF'
    Types: deb
    URIs: https://github.com/rgregg/agent-secret-broker/releases/latest/download/
    Suites: ./
    Signed-By: /etc/apt/keyrings/asb-approver.asc
    EOF
    sudo apt update && sudo apt install asb-approver

The repository's signing key is ed25519 "ASB Approver apt repository" with the fingerprint

    824D B81B 5C31 8063 C36D  3D6E 589D 4E4E A936 4444

The `grep` line deletes the downloaded key unless it is exactly that one, and `apt update` then refuses the
source. Compare the fingerprint with this page on GitHub, not with a copy someone sent you. apt installs only what
that key signed. To let unattended-upgrades install it too, add `"origin=asb-approver";` to `Unattended-Upgrade::Origins-Pattern` in `/etc/apt/apt.conf.d/50unattended-upgrades`.
Without the repository, download `asb-approver_<version>_<arch>.deb` and its `.sha256`, check it with
`sha256sum -c`, and `sudo apt install ./asb-approver_<version>_<arch>.deb`; you then upgrade by hand.

The tray icon needs the Ubuntu AppIndicators extension, which stock Ubuntu turns on. On GNOME a click on the icon
opens its menu (**Open ASB Approver** is first) and a double click opens the window; GNOME's extension doesn't let
a single click open it. **Open Broker** in that menu, and **Open broker** in the window, open the broker's web page
in your browser, whether or not anything is waiting. The broker and identity provider setup is the same as for the Mac app, and so is signing
in: type the approval site's address (with `approver_api.api_url` set) or the client URL. The app's guide is
[crates/asb-approver/README.md](../crates/asb-approver/README.md).

## Which versions go together

Install every piece from the same release where you can, and upgrade them together with the broker. The broker
tells an `asb` that is older than it expects, and the **Clients** tab marks each client running an outdated
`asb`. The Mac app updates itself, and the Linux app updates through apt. The root helper doesn't, so reinstall it
when you upgrade.

## Building from source instead

- **Broker:** `docker build` in the repository root ([setup.md](setup.md)).
- **`asb` and the helper:** `cargo build --release --locked -p asb-cli` / `-p asb-root-exec` (Rust 1.88 or newer).
- **The Mac app:** XcodeGen and Xcode ([macos/ASBApprover/README.md](../macos/ASBApprover/README.md)).
- **The Linux app:** `cargo deb -p asb-approver` with the GTK 4 and libadwaita development packages
  ([crates/asb-approver/README.md](../crates/asb-approver/README.md)).
