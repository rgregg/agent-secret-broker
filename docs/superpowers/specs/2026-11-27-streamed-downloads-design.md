# Streamed, binary-safe `asb http` responses

Status: design, approved approach A (relay at pickup). 2026-11-27.

## Why

An agent needs to fetch large and binary responses through the broker, for example a 32 MB photo. Today that
fails twice over:

1. **Size.** `_exchange` (`secret_broker/broker.py`) reads at most `MAX_RESPONSE_BYTES` (1,000,000) and cuts the
   body there silently: no flag, no warning, normal exit code. Sessions have the same cap (`sessions.READ_LIMIT`).
2. **Binary.** Every response body is decoded as UTF-8 with `errors="replace"` before masking, so any non-UTF-8
   body (a JPEG, a zip, a protobuf) reaches the agent corrupted, at any size.

The whole response is also held in memory, several copies of it, and the container is limited to 256 MB, so
raising the constant is not an option.

## Goals

- `asb http NAME METHOD URL ... -o FILE` streams the upstream body to FILE, byte for byte, with no size limit
  short of a configurable ceiling (default 256 MB), at flat broker memory (a few chunks per download).
- Every `asb http` response is binary-safe, with or without `-o`: a non-UTF-8 body arrives as the exact bytes.
- The credential masking guarantee is unchanged: the agent never receives a credential value the request used, in
  any of the spellings `masking.py` covers.
- A response cut at the in-memory cap (no `-o`) says so: `truncated: true` and a stderr warning.

## Non-goals (this change)

- Streaming WebSocket frames, `env` mode, `exec` output.
- Resuming a broken download (Range). A failed download is simply retried as a new request.
- Raising the in-memory (no `-o`) cap. It stays 1,000,000 bytes.
- Extending the legacy Python client (`client/asb`). It gets no `-o`; see "Python client" below.

## Anti-goals

- Never write a partial or credential-bearing file at FILE. A download either completes clean or leaves FILE as it
  was (absent, or the previous file untouched).
- Never splice `***` into a binary body. A binary body that contains a credential is refused, not altered.
- A download (`-o`) is never masked, text or binary: any credential hit aborts it (the human's decision,
  2026-11-27). There is one stream scanner and no masking stream path; a large text export that echoes a
  credential fails rather than arriving with `***` in it.
- Never hold a whole download in broker memory, and never write a download to the broker's disk.

## Approaches considered

- **A. Relay at pickup (chosen).** Approval does no upstream call for a download; it issues a one-time ticket.
  The client then opens `GET /v1/requests/{id}/body`, and on that connection the broker makes the upstream request
  and relays chunks through a streaming byte scanner. Flat memory, no disk, any size. Trade-off: the upstream call
  happens at pickup (seconds after approval) and needs the client to stay connected.
- **B. Spool to broker disk.** Fetch the whole body to `data/` at approval, scan while writing, then serve the file.
  Verdict known before any byte leaves; fits the release thread unchanged. Rejected: user photos on VM 122's disk,
  cleanup/expiry/size management, double latency.
- **C. Bigger in-memory cap with base64 JSON.** Rejected: a 32 MB body in several copies plus base64 exceeds the
  256 MB container limit.

## How it works today (what this touches)

- `POST /v1/requests` creates a request; the client long-polls `GET /v1/requests/{id}?wait=25`.
- On approval (human or policy), `_release` runs on the release thread. For plain http it calls `_do_http` ->
  `_exchange`, which sends the request through `_opener_for(tls, guard, entries)` (destination guard, TLS policy,
  no redirects), reads the body, masks headers and body, and stores `{"http": {status, headers, body}}` as the
  result. Audit: `http_executed` (`upstream_status`, `response_bytes`, `masked_over_budget`, `duration_ms`).
- `take_result` hands the result out exactly once (`approved` -> `released`), auditing `delivered`.
- The masker (`masking.Masker`) is built from the request's own filled credential values plus
  `guard.mask_values` (the proxy secret). It matches every form with `str.find`, merges spans, replaces with
  `***`; over budget the body is `WITHHELD`. `margin` and `tail_prefix_len` already support reading past a cut.
- The Rust client (`crates/asb-cli/src/cmd_http.rs`) prints `HTTP <status>` on stderr and the body string on
  stdout; exit 0 below 400, else `HTTP_ERROR`. Request bodies are already binary-safe (`read_body` sends
  non-UTF-8 as `body_b64`).
- The client API is reached through Caddy on VM 125, which relays chunked responses and propagates an upstream
  that closes early.

## Design

### 0. What counts as a credential in a response (one rule for every http response)

Decided by the human, 2026-11-27: the same rule applies with and without `-o`, to text masking and to binary /
download refusal alike.

- **Only secret values.** A credential variable is secret unless (a) it reads the `username` field of a login
  item, or (b) its metadata marks it `"secret": false` (a per-variable flag, settable in the credential editor,
  for things like a `client_id` key of a structured value). Everything else is secret, including Bitwarden
  custom fields of type text (tokens are often pasted into text fields; inferring "not secret" from the field
  type would fail open). The proxy secret (`guard.mask_values`) is always secret. *(The two exceptions and the
  default are my call.)*
- **Only spellings of 8+ bytes.** A form (raw value, each line of a multi-line value, every derived encoding)
  counts only when it is at least 8 bytes long. Derived forms already have this minimum (`MIN_DERIVED`); the
  change is that raw values of 4 to 7 characters are no longer matched anywhere, so `MIN_LEN` becomes 8 for http
  responses. A random 8-byte hit in a 256 MB download is about one in 10^11 per form.
- Consequence, accepted: a secret value shorter than 8 characters (a short PIN) is no longer masked if an
  upstream echoes it, in text or binary.
- Values that are not secret (usernames) are not masked at all any more in http responses, so an agent may see
  its own username echoed back. A username is not a secret the broker protects.
- Scope: **every way a response reaches the agent**, with no differences between connection methods (the human's
  decision, 2026-11-27): plain `asb http`, `--session` calls, `--plan` calls, and WebSocket frames, headers and
  bodies, with and without `-o`. One function decides the secret values and one builds the masker from them; the
  session's captured values and cookie-jar values are secret like any other (they are session tokens).

### 0b. The same behaviour on every connection method

| | text | binary | `-o` |
|---|---|---|---|
| plain http | masked `***` | exact bytes (`body_b64`); refused on a hit | streamed; aborted on a hit |
| `--session` | masked `***` | exact bytes; refused on a hit | streamed; aborted on a hit |
| `--plan` | masked `***` | exact bytes; refused on a hit | streamed; aborted on a hit |
| WebSocket frame | masked `***` (as today, across frames) | exact bytes (base64 in `recv`); the frame is withheld on a hit | n/a (frames, not a body) |

- WebSocket binary frames are shown for the first time: `{"seq","type":"binary","b64":...,"bytes":N}`. A binary
  frame containing a secret is replaced by `{"seq","type":"binary","bytes":N,"withheld":"credential"}` and audited;
  the session stays open *(my call: closing the session for one echoed frame would be harsher than the http rule,
  which refuses that one response)*. Existing frame-size and queue caps still apply.
- `-o` with `--session`: the body is streamed and scanned like any download; `--capture NAME=json:...` reads the
  body and is refused together with `-o` (usage error), while header and cookie captures work. The session's
  call count and expiry apply to the download as to any call; the jar and captures are updated from the response
  headers before the body is relayed.
- `-o` with `--plan`: the frozen request is sent exactly as matched (`_exchange_frozen` rules) at pickup, under
  the same ticket flow.

### 1. Byte masking (shared by both paths)

Add byte-level matching to `masking.Masker`: the same forms, each encoded UTF-8, searched with `bytes.find` in the
raw body. Same budgets, same span merging. Two operations:

- `find_bytes(buf) -> bool / spans`: whether any form occurs in `buf` (and where).
- A **stream scanner**: fed chunks in order, it scans `held_tail + chunk`, emits all but the last `max_len - 1`
  bytes (which could be the start of a match that completes in the next chunk), and keeps those as the new tail.
  At end of stream the tail is scanned whole. Any hit -> the scanner reports a match and emits nothing further.
  The tail also covers the leading-suffix case at offset 0 (an upstream answering a Range request mid-secret):
  check the first `max_len - 1` bytes against form suffixes, as `mask_head` does for text. *(Builder's call,
  revisited: `Range` is already a forbidden request header (`httpcheck.FORBIDDEN_HEADERS`), so this check is kept
  only as defence in depth.)* A trailing proper prefix of a form at the end counts as a match only when the
  stream was cut at `max_bytes` (as `mask_tail` applies only to a cut body today); a stream that ended on its own
  is complete and its final tail is scanned for whole forms only.
- An over-budget masker (`over_budget`) refuses every download outright (same as `WITHHELD` today).

Text and binary are decided by the bytes: a body that decodes as strict UTF-8 is **text**, anything else is
**binary**.

### 2. Without `-o` (in memory, up to 1,000,000 bytes)

- Read as today (`MAX_RESPONSE_BYTES + margin`).
- **Text body:** unchanged behaviour: masked with `***`, cut, `body` string.
- **Binary body:** scanned with the byte masker. No hit -> the result carries `body_b64` (the exact bytes, cut at
  the cap) instead of `body`. Hit -> the release fails with a fixed reason (`credential_in_response`), audited
  (`http_executed` with `refused: "credential_in_binary"`); no body reaches the agent.
- Both carry `truncated: true` when the upstream sent more than the cap, and `body_bytes` (bytes delivered).
- Headers are always masked as text, as today.
- Rust client: write `body` as UTF-8, or `body_b64` decoded, raw to stdout. On `truncated`, print
  `asb: response truncated at the broker's 1000000-byte cap; use -o FILE for the whole body` on stderr. The exit
  code is unchanged (the status decides it).

### 3. With `-o FILE` (streamed)

**Request.** The client adds `"download": true` to the request payload, for plain, session and plan calls alike
(section 0b). Everything up to approval is identical: same card, same rules, same policies, same risk check. The
approval card and history say "download".

**Approval.** `_release` for a download makes no upstream call. It stores a result of
`{"download": {"ticket": <random 32 bytes, urlsafe b64>}}` with a short expiry (`downloads.ticket_ttl_s`,
default 60 s). `take_result` delivers it once, as now. The ticket is tied to the request id and the client id.

**Pickup.** The client opens `GET /v1/requests/{id}/body` with `X-Asb-Ticket: <ticket>` (client-authenticated
like every client API call). The broker:

1. Checks the ticket (constant-time), the client, and the expiry; redeems it (single use). Anything wrong -> 404,
   as for an unknown request.
2. Re-reads the credential values (as `_release` does for plain http), builds the request exactly as `_do_http`
   does, and sends it through the same `_opener_for` (destination guard, TLS policy, no redirects), with a
   per-read timeout of 30 s rather than a whole-transfer timeout.
3. Masks the upstream headers as text. If the upstream `Content-Length` exceeds `downloads.max_bytes` it refuses
   before reading the body (`too_large`).
4. Answers `200` with `Transfer-Encoding: chunked` (HTTP/1.1 for this response), `Content-Type:
   application/octet-stream`, and `X-Asb-Upstream-Status: <code>` plus `X-Asb-Upstream-Headers: <JSON of the
   masked upstream headers, Set-Cookie dropped>`.
5. Relays: read upstream in chunks (64 KiB), feed the stream scanner, write what it emits as chunks. Stop counting
   at `downloads.max_bytes`.
6. Clean end -> the terminating zero-length chunk, then a trailer-free close. On a scanner hit, over
   `max_bytes`, an upstream read error or timeout: **close the connection without the terminating chunk**. The
   client sees an incomplete chunked body, never a clean end.

An upstream error status (4xx/5xx) is still relayed as a body (it is what the upstream said), with
`X-Asb-Upstream-Status` carrying the code.

Failures before any body byte is sent (ticket refused, destination refused, connect failure, `too_large`) answer
a JSON error with a fixed label instead of the chunked body, using `errclass` labels like the existing http path.

**Abort reason for the client.** The client cannot read a reason from a cut connection, so the broker records the
outcome against the request and the client asks once afterwards: after a broken transfer, `asb` calls
`GET /v1/requests/{id}?wait=0` and the result carries `download_outcome` (`credential_in_response`,
`too_large`, `upstream_error`, `upstream_timeout`). `asb` prints a fixed message per label, e.g.
`asb: download aborted: the response contained the credential; nothing was written`.

**Client (Rust).** `asb http NAME METHOD URL [-H ...] [-d ...] -o FILE`:

- Refuses `-o` together with a `json:` capture (usage error, exit 2). `-o -` means stdout (raw bytes, same scan and
  abort rules; partial output may already have been written to stdout before an abort, and `asb` then exits
  non-zero with the reason on stderr).
- Writes to a temporary file in FILE's directory (`.FILE.asb-XXXXXX`, mode 0600), fsyncs, and renames over FILE
  only after the clean terminating chunk. On any failure it deletes the temp file; FILE is untouched.
- Prints `HTTP <status>` on stderr as today, and `asb: wrote N bytes to FILE`. Exit code: 0 below 400, else
  `HTTP_ERROR`; an aborted download exits 3 (`asb: download aborted: <reason>`) unless the error is a refusal
  with its own code.
- Uses the existing `asb-client` (`ureq`) with a streaming reader; ureq reports a chunked body that ends without
  its terminating chunk as an I/O error (the builder verifies this with a test against the real server).

### 4. Configuration

```json
"downloads": {"max_bytes": 268435456, "ticket_ttl_s": 60}
```

Validated at startup like other blocks (`parse_config`, naming the field). `max_bytes` from 1 MB to 4 GB;
`ticket_ttl_s` from 10 to 600. No `enabled` switch: a download needs the same approval as any http call.

### 5. Audit

- `http_download_ticket` at approval (instead of `http_executed`).
- `delivered` with `kind: "download_ticket"` when the ticket is handed to the client.
- `http_download_started` (upstream status, upstream content length if any) when the upstream answers.
- `http_download_finished`: `outcome` (`complete`, `credential_in_response`, `too_large`, `upstream_error`,
  `upstream_timeout`, `client_gone`), `bytes`, `duration_ms`. A credential hit is recorded in the audit log and shows
  in the request's history; there is no new notification for it *(my call)*.
- The no-`-o` binary refusal: `http_executed` with `refused: "credential_in_binary"`.

### 6. Threads and the watchdog

The relay runs on the client API handler thread that serves `GET .../body` (ThreadingHTTPServer, daemon threads),
holding no broker lock while it transfers: it takes `_lock` only to redeem the ticket and to record the outcome.
The watchdog therefore never sees a long download as a hang.

### 7. Docs

`docs/reference.md` (http mode, sessions, plans and WebSocket sessions: binary bodies, `truncated`, downloads,
the secret-values rule and `"secret": false`, `downloads` config, audit events),
`docs/cli.md` and `asb help http` text (`-o`), and `asb guide`. `tests/test_cli_text_sync.py` keeps help text in
sync.

## Python client

Deprecate `client/asb`: it gets a deprecation notice on stderr pointing at the Rust `asb`, and no new features.
The new tests for `-o` and binary bodies run against the Rust binary directly; tests that need the Python client
to have `-o` are not written. Removing the Python client and moving the suite fully onto the Rust binary is a
separate issue.

## Testing (the builder plans the detail)

- Byte masker / stream scanner property tests: a form at every offset across a chunk boundary, at offset 0
  (suffix), at the end (prefix), every derived form, over budget, chunk sizes from 1 byte up.
- Broker: binary body without `-o` -> exact bytes in `body_b64`; binary with a credential -> refused; text
  unchanged; `truncated` set at the cap.
- Download end to end against a local upstream: 32 MB random body arrives byte-identical (sha256), broker RSS
  stays flat; credential planted mid-body / across a chunk boundary / at the very end -> connection cut, no FILE,
  outcome `credential_in_response`, audited; over `max_bytes`; upstream stalls; ticket reuse, expiry, other
  client; destination guard still applies; redirects still not followed.
- The same cases through `--session` and `--plan`, and WebSocket binary frames (delivered, withheld on a hit).
- The secret-values rule: a username var and a `"secret": false` var are not matched; a 7-character secret is not
  matched; an 8-byte one is, in every connection method.
- Rust client: temp file and rename, FILE untouched on abort, `-o -`, `-o` with a `json:` capture refused.

## Builder notes (settled while reviewing)

- The client listener answers HTTP/1.0 (no `protocol_version`); the `/body` response must be sent as HTTP/1.1 to
  use chunked encoding.
- Requests are dropped from `_by_id` 300 s after `expires`; a request whose download is running (or just finished)
  must stay alive long enough for the `download_outcome` lookup.

## Left to the builder

Chunk size; the exact module layout (a new `secret_broker/downloads.py` is suggested); how the ticket is stored on
the request; the exact wording of messages (they follow the existing fixed-label style); how tests start a large
upstream.
