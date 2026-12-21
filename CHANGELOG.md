# Changelog

Notable changes to the broker, the `asb` CLI and the approver apps. Releases and their binaries are on the
[release page](https://github.com/rgregg/agent-secret-broker/releases).

## Unreleased

### Changed

- **YOLO mode lasts up to 8 hours** (was 60 minutes). Settings offers 5, 15 and 30 minutes and 1, 2, 4 and 8
  hours; the broker refuses anything over 480 minutes. Its countdown shows hours (h:mm:ss) from an hour up. The
  approver apps need no update: they only show when it ends and can turn it off.

### Removed

- **The shared client key.** The broker no longer accepts one key shared by every machine. Every request must
  come from an enrolled client (`asb enroll`), which gets its own credential that you approve once and can
  disable or revoke on the Clients tab. Removed with it: the `client_key_file` and `legacy_client_key` settings,
  the `legacy` / "shared key (legacy)" pseudo-client (its Clients-tab row, its card text and its exceptions in
  timed grants, auto-approve rules, sessions, plans, sudo and remote exec), `plans.allow_legacy`,
  `features.legacy_client_key` in `GET /v1/status`, and the `legacy_denied` auth-failure reason.

### Upgrading

- Enroll every machine before you upgrade: a machine still sending the old key gets `401 bad client key`
  (`asb` exit 3) and should run `asb enroll`.
- Old settings do not stop the broker. `client_key_file`, `legacy_client_key`, a `clients.legacy` override and
  `plans.allow_legacy` are ignored, with one `warning: ... is no longer used ...: ignored` line each at startup.
  The key file is never read. Keep `client_key_file` and its secret file until you will not roll back: an
  older build reads that file at startup and will not start without it. Then remove both.
- Old history stays readable. Audit entries and history keep the `legacy` client id they were written with; the
  request detail page labels it "the shared key, since removed", and a rule still scoped to it shows as
  "shared key (removed)", never matches, and can be revoked from the credential's Policies page.
- `clients.json` written by an older build loads unchanged; its `legacy` counters block is dropped on the next write.
- `SECRET_BROKER_KEY` still works in the CLI, as an enrolled client's key.
