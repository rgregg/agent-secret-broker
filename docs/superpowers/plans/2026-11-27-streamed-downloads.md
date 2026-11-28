# Streamed, Binary-Safe Responses Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every response the broker hands an agent (plain http, session, plan, WebSocket) is binary-safe and masked by one rule, and `asb http ... -o FILE` streams bodies of any size (up to `downloads.max_bytes`) with flat broker memory, aborting on a credential hit.

**Architecture:** One function decides which values are secret and one masker (8-byte minimum, case-folded) scans text and bytes. In-memory bodies return `body` (text, masked) or `body_b64` (binary, refused on a hit). A download is approved like any call but releases a single-use ticket; the client redeems it on `GET /v1/requests/{id}/body`, where the broker makes the upstream call and relays chunks through a stream scanner, cutting the chunked response on a hit.

**Tech Stack:** Python 3.12 stdlib broker (`http.server`, `urllib`), Rust `asb` (`ureq` via `asb-client`), unittest + pytest runner, cargo.

**Spec:** `docs/superpowers/specs/2026-11-27-streamed-downloads-design.md` (read it first; this plan argues from it).

## Global Constraints

- A form counts only at **8+ bytes** (raw values too): `masking.MIN_LEN = 8` for every response path.
- Secret values: every credential variable except (a) one whose `field` is `"username"`, (b) one whose metadata has `"secret": false`. Proxy secret (`guard.mask_values`), session cookie-jar values and session captures are always secret.
- Text = strict UTF-8 decode succeeds; anything else is binary.
- Text is masked with `masking.MARK` (`***`); binary in memory is refused (`credential_in_response`); a download is aborted. Never splice `***` into bytes.
- In-memory cap stays `MAX_RESPONSE_BYTES = 1_000_000` (sessions `READ_LIMIT`), now reported: `truncated: true`, `body_bytes`.
- `downloads` config: `{"max_bytes": 268435456, "ticket_ttl_s": 60}`; `max_bytes` 1,048,576..4,294,967,296; `ticket_ttl_s` 10..600; unknown keys refused at startup naming `downloads.<key>`.
- Download outcome labels (closed set): `complete`, `credential_in_response`, `too_large`, `upstream_error`, `upstream_timeout`, `client_gone`.
- Relay chunk size 64 KiB; per-read upstream timeout 30 s; relay holds no broker lock while transferring.
- Ticket: 32 random bytes, urlsafe base64, single use, tied to request id + client id, compared with `secrets.compare_digest`; any mismatch answers 404 `unknown request`.
- `client/asb` (Python) gets no new features; it prints `asb: this Python client is deprecated; install the Rust asb (see docs/cli.md)` on stderr once per run.
- Every new or changed CLI message is a fixed string (no upstream text), matching the existing style.

## Review Focus

- **A credential split across the 64 KiB chunk boundary, or across two WebSocket binary frames' worth of reads** — must still abort/withhold. (Task 3 property test; Task 7 end-to-end test.)
- **The client disconnects mid-download** — the broker must stop reading upstream, audit `client_gone`, and not leak a thread or hold `_lock`. (Task 7 test `test_client_gone_stops_upstream`.)
- **FILE already exists and the download aborts** — the old FILE must be untouched and no temp file left behind. (Task 8 test `test_abort_leaves_existing_file`.)
- **An upstream that sends no Content-Length and runs past `max_bytes`** — cut at exactly `max_bytes`, outcome `too_large`, no FILE. (Task 7 test `test_unbounded_upstream_cut_at_max`.)
- **The ticket is redeemed twice, late, or by another client** — 404 each time, upstream never called. (Task 6 tests.)

---

### Task 1: One rule for which values are secret

**Files:**
- Modify: `secret_broker/broker.py` (`Broker._entry` var parsing ~line 505; new `Broker.secret_values`; `_do_http`/`_exchange` callers; `_session_http`; `_ws_open` / wherever `wssessions` gets `values` ~`wssessions.py:902`)
- Modify: `secret_broker/planflow.py:371` (`_exchange_frozen(done, list(env.values()), ...)`)
- Modify: `secret_broker/sessions.py` (`run_http`: `list(env.values())` at the margin and in `secret_values`)
- Modify: `secret_broker/crededitor.py` (`widened`: new label; variable row shows "not secret")
- Test: `tests/test_secret_values.py` (new)

**Interfaces:**
- Produces: `Broker.secret_values(self, names: list[str], env: dict[str, str]) -> list[str]` — the values of `env` whose variable is secret under the Global Constraints rule, plus `self.dest_guard.mask_values`. Every masker in the http, session, plan and ws paths is built from this (sessions add jar/captures on top).
- Produces: `_entry` keeps `vars_[var]["secret"] = False` only when the metadata says `"secret": false`; any non-bool `secret` raises `ValueError(f"{var}: secret must be true or false")`.
- Produces: `crededitor.widened` returns `"secret_cleared"` when a variable is secret in `old` and not in `new`.

- [ ] **Step 1: Write failing tests** in `tests/test_secret_values.py` (subclass the editor `Base` used by `tests/test_credential_editor.py`):
  - `test_username_field_is_not_secret`: a login credential with `X_USERNAME` (field username) and `X_PASSWORD` → `secret_values(["x"], env)` contains the password, not the username.
  - `test_secret_false_is_not_secret_and_bad_type_refused`: `"secret": false` var excluded; `"secret": "no"` → `_entry` raises with text starting `X_ID: secret must be`.
  - `test_proxy_secret_always_included`.
  - `test_clearing_secret_is_a_widening`: `crededitor.widened(old, new)` contains `"secret_cleared"`.
  - `test_http_echo_of_username_is_not_masked_password_is`: through `test_e2e.Harness`'s echo upstream, an http call whose upstream echoes both values returns the username in clear and the password as `***`.
- [ ] **Step 2: Run** `python -m pytest tests/test_secret_values.py -q` — expect failures (`secret_values` missing).
- [ ] **Step 3: Implement** `secret_values`, the `_entry` flag, the `widened` label, the editor note, and replace every `list(env.values())` / `values` passed to a masker in the four paths with `self.secret_values(req.names, env)` (sessions: pass the filtered list into `run_http` as a new keyword `secret_env_values: list[str]`; keep `env` for filling).
- [ ] **Step 4: Run** the new file plus `tests/test_credential_editor.py tests/test_sessions.py tests/test_ws_sessions*.py tests/test_plans*.py` — all pass. Existing tests whose secret was a username may need the credential's password var instead; change the fixture, not the assertion's intent.
- [ ] **Step 5: Commit** `Secret values: usernames and "secret": false variables are not masked; one function for every path`.

### Task 2: One masker — 8-byte minimum and case-folded text matching everywhere

**Files:**
- Modify: `secret_broker/masking.py` (`MIN_LEN = 8`; move WebSocket's case-fold and percent-decode passes into `Masker.mask`)
- Modify: `secret_broker/wssessions.py:516-600` (`_mask_plain`/`_mask_one` call the shared masker; drop `masker_lc`)
- Test: `tests/test_masking.py` (existing; add cases), plus fix fixtures that relied on 4–7 character secrets

**Interfaces:**
- Produces: `Masker.mask(text: str) -> str` masks raw/derived forms, case-insensitively (lowercased text against lowercased forms, spans mapped back only when `len(text.lower()) == len(text)`, as `_mask_plain` does today), then a percent-decoded pass as `_mask_one` does. `get_masker(values)` unchanged signature.
- Produces: `Masker.forms_lower: list[bytes]` — every form lowercased and UTF-8 encoded, for Task 3.

- [ ] **Step 1: Write failing tests** in `tests/test_masking.py`:
  - `test_seven_byte_secret_not_masked_eight_is`: `get_masker(["abcdefg"]).mask("x abcdefg y") == "x abcdefg y"`; `get_masker(["abcdefgh"]).mask("x abcdefgh y") == "x *** y"`.
  - `test_mixed_case_echo_masked_in_any_text`: secret `"Tok3nValue99"`, text `"tOK3NvALUE99"` → `"***"`.
  - `test_partly_percent_encoded_echo_masked`: secret `"Tok3n/Value"`, text `"Tok3n%2FValue"` → contains no `"Tok3n"`.
- [ ] **Step 2: Run** `python -m pytest tests/test_masking.py -q` — the three fail.
- [ ] **Step 3: Implement** the constant change and move the two ws passes into `Masker.mask`; `wssessions` keeps only its stream hold-back (`stream_mask`) built on the shared `mask` and `tail_prefix_len`.
- [ ] **Step 4: Run the full suite** `python tests/run_tests.py` — fix fixtures that used 4–7 character secrets by lengthening the secret (never by weakening an assertion). Expected: `0 failing unit(s)`.
- [ ] **Step 5: Commit** `Masker: 8-byte minimum and case-folded, percent-decoded matching for every connection method`.

### Task 3: Byte scanning and the stream scanner

**Files:**
- Modify: `secret_broker/masking.py`
- Test: `tests/test_stream_scanner.py` (new)

**Interfaces:**
- Consumes: `Masker.forms_lower` (Task 2).
- Produces: `Masker.hit_in_bytes(buf: bytes) -> bool` — any form occurs in `buf.lower()` (ASCII lowercasing; forms are lowercased the same way). Over-budget masker → always `True`.
- Produces: `class StreamScanner` in `masking.py`: `__init__(self, masker: Masker)`, `feed(self, chunk: bytes) -> bytes | None` (bytes safe to emit now, or `None` on a hit; after a hit every call returns `None`), `finish(self, cut: bool) -> bytes | None` (the held tail if clean; when `cut` is true a trailing proper prefix of a form ≥ 8 bytes is a hit). Held tail is `masker.max_len - 1` bytes. The first `max_len - 1` bytes are also checked for a leading proper suffix of a form (≥ 8 bytes).

- [ ] **Step 1: Write failing tests**:
  - `test_clean_stream_round_trips`: random 3 MB fed in chunks of 1, 7, 4096 and 65536 bytes → concatenated output equals input.
  - `test_hit_at_every_offset_across_boundary`: secret `"S3cretValue_1234"`; for chunk size 64 and every offset 0..80 where it is planted (raw, base64, hex, upper-case), feeding returns `None` before any byte of the secret is emitted (assert the emitted prefix never contains the first 8 bytes of the form).
  - `test_suffix_at_start_and_prefix_at_cut_end`: body starting with the last 10 bytes of the secret → hit; body ending with its first 10 bytes → hit with `finish(cut=True)`, clean with `finish(cut=False)`.
  - `test_over_budget_masker_refuses_everything`.
  - `test_hit_in_bytes_ignores_short_values`: a 7-byte value planted in bytes → `False`.
- [ ] **Step 2: Run** `python -m pytest tests/test_stream_scanner.py -q` — fail (names missing).
- [ ] **Step 3: Implement** with `bytes.find` over `(tail + chunk).lower()` per form; emit `window[:-hold]`.
- [ ] **Step 4: Run** — pass.
- [ ] **Step 5: Commit** `Masker: byte scanning and a chunked stream scanner`.

### Task 4: Binary-safe in-memory bodies for http, session and plan calls

**Files:**
- Modify: `secret_broker/masking.py` (new `response_body`)
- Modify: `secret_broker/broker.py` (`_exchange`; `_release` audit; `errclass` label)
- Modify: `secret_broker/errclass.py` (label `credential_in_response`)
- Modify: `secret_broker/sessions.py` (`run_http` body)
- Modify: `crates/asb-cli/src/cmd_http.rs` (output)
- Test: `tests/test_binary_bodies.py` (new; runs the Rust binary for the CLI cases, `skipUnless(shutil.which("cargo"))`, building `-p asb-cli` once per class as `tests/test_sudo_mode.py:299-310` does)

**Interfaces:**
- Consumes: `Masker.mask`, `Masker.hit_in_bytes`.
- Produces: `masking.response_body(masker: Masker, raw: bytes, cut: int) -> dict` → `{"body": str}` (text, masked, cut) or `{"body_b64": str}` (binary, exact bytes cut at `cut`), always with `"truncated": bool` and `"body_bytes": int`; raises `masking.CredentialInBody` for binary with a hit. `_exchange` and `sessions.run_http` merge this dict into their result.
- Produces: release failure label `credential_in_response`; audit `http_executed` gains `refused="credential_in_binary"` on that path.
- Produces (Rust): `asb http` writes `body` as UTF-8 or decoded `body_b64` raw to stdout; on `truncated` prints `asb: response truncated at the broker's 1000000-byte cap; use -o FILE for the whole body` on stderr.

- [ ] **Step 1: Write failing tests**: `test_jpeg_bytes_arrive_exact` (2,000-byte non-UTF-8 body → `body_b64` decodes to the exact bytes, plain and `--session`); `test_binary_with_secret_refused` (plain, session, plan → request `failed`, error label `credential_in_response`, audit `refused`); `test_text_unchanged_and_truncated_flag` (1.5 MB text → `truncated: true`, `body_bytes == 1000000`); `test_cli_writes_raw_bytes_and_warns` (Rust `asb http` stdout bytes equal the upstream bytes; truncated case prints the warning).
- [ ] **Step 2: Run** `python -m pytest tests/test_binary_bodies.py -q` — fail.
- [ ] **Step 3: Implement** `response_body`, wire `_exchange`, `run_http` (keep the `json:` capture reading the raw bytes as today), the error label and the Rust output.
- [ ] **Step 4: Run** the new file, `tests/test_sessions.py`, `tests/test_plans*.py`, `cargo test -p asb-cli`, then `python tools/run_tests_against_rust_cli.py` — pass (add the new Rust-only tests to `tests/rust_cli_known_gaps.txt` only if the Python client runs them; it must not — mark the class Rust-only).
- [ ] **Step 5: Commit** `Responses are binary-safe: body_b64 for non-UTF-8 bodies, refused on a credential hit, truncation reported`.

### Task 5: WebSocket binary frames under the same rule

**Files:**
- Modify: `secret_broker/wssessions.py:686-700` (binary branch), `take` (byte accounting)
- Modify: `crates/asb-cli/src/cmd_ws.rs` (`ws_print`; new `recv --json`)
- Test: `tests/test_ws_binary_frames.py` (new)

**Interfaces:**
- Consumes: `Masker.hit_in_bytes`.
- Produces: a clean binary frame is queued as `{"seq","type":"binary","bytes":N,"b64":...}`, counted at its base64 length against `RECV_RESPONSE_BYTES` and the queue caps; a frame with a hit is queued as `{"seq","type":"binary","bytes":N,"withheld":"credential"}` and audited `ws_frame_withheld` (`session`, `bytes`). The session stays open.
- Produces (Rust): `asb ws recv` default prints text frames as today and, for a binary frame, `asb: binary frame (N bytes); use --json to receive it` (or `asb: binary frame (N bytes) withheld: it contained the credential`) on stderr; `asb ws recv --json` prints each frame object as one JSON line on stdout.

- [ ] **Step 1: Write failing tests** against the existing WebSocket test server helper used by `tests/test_ws_sessions*.py`: clean binary frame delivered with exact `b64`; frame containing the secret → `withheld`, audited, next text frame still delivered; Rust `recv --json` prints the frame line.
- [ ] **Step 2: Run** — fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the ws test files and `cargo test -p asb-cli` — pass.
- [ ] **Step 5: Commit** `WebSocket binary frames are delivered, and withheld on a credential hit`.

### Task 6: Download requests, config and the ticket

**Files:**
- Create: `secret_broker/downloads.py` (config, ticket store, outcome record)
- Modify: `secret_broker/__main__.py` (`downloads.parse_config(cfg.get("downloads"))` at startup)
- Modify: `secret_broker/broker.py` (request validation accepts `"download": true` for http/session/plan; `_release` and the plan/session release paths issue a ticket instead of calling upstream; `take_result` delivers it; `_expire_locked` keeps a request with a live ticket or running download; approval card / history say "download")
- Modify: `secret_broker/planflow.py` (plan calls with `download`)
- Test: `tests/test_downloads_ticket.py` (new)

**Interfaces:**
- Produces: `downloads.parse_config(raw, field="downloads") -> {"max_bytes": int, "ticket_ttl_s": int}` (Global Constraints values).
- Produces: `class Tickets` in `downloads.py`: `issue(self, rid: str, client_id: str, spec: dict, now: float) -> str`, `redeem(self, rid: str, client_id: str, ticket: str, now: float) -> dict | None` (the stored spec once; `None` for wrong/late/reused/other client), `record(self, rid: str, outcome: str, bytes_: int) -> None`, `outcome(self, rid: str) -> dict | None`. Thread-safe with its own lock (not `_cfg_lock`/`_lock`).
- Produces: `Broker.downloads: Tickets`, `Broker.downloads_cfg`. `take_result` for a download returns `{"status": "approved", "download": {"ticket": t}}` once (audit `delivered`, `kind="download_ticket"`); afterwards `GET /v1/requests/{id}` returns `{"status": "released", "download_outcome": <label or null>}`.
- Produces: audit `http_download_ticket` at release (instead of `http_executed`).

- [ ] **Step 1: Write failing tests**: config defaults/bounds/unknown key; approval issues a ticket and no upstream request is made (upstream hit counter stays 0); `redeem` succeeds once, then `None`; late (past `ticket_ttl_s`) → `None`; another client's id → `None`; a `download` request with a `json:` capture is refused `invalid`; the request is still in `_by_id` 400 s after `expires` while its download is running.
- [ ] **Step 2: Run** `python -m pytest tests/test_downloads_ticket.py -q` — fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new file and `python tests/run_tests.py` — pass.
- [ ] **Step 5: Commit** `Downloads: approval issues a single-use ticket; downloads config`.

### Task 7: The relay endpoint `GET /v1/requests/{id}/body`

**Files:**
- Modify: `secret_broker/downloads.py` (`relay`)
- Modify: `secret_broker/broker.py` (client handler `do_GET` route before the `/v1/requests/` long-poll; reuse `_do_http`'s request building and `_opener_for`; session variant via `sessions.run_http`'s request building with jar/capture updates from headers before the body; plan variant via `_exchange_frozen`'s request building)
- Modify: `secret_broker/sessions.py` (split `run_http` so the request build + header/jar/capture handling can be used without reading the body: `prepare_http(...) -> (urllib.request.Request, finish_headers)`; the in-memory path calls both)
- Test: `tests/test_downloads_relay.py` (new)

**Interfaces:**
- Consumes: `Tickets.redeem/record`, `StreamScanner`, `Broker.secret_values`, `downloads_cfg`.
- Produces: `downloads.relay(handler, upstream_response, scanner: StreamScanner, max_bytes: int, masked_headers: dict, status: int) -> tuple[str, int]` (outcome label, bytes sent). It sends `HTTP/1.1 200`, `Transfer-Encoding: chunked`, `Content-Type: application/octet-stream`, `X-Asb-Upstream-Status`, `X-Asb-Upstream-Headers` (JSON, Set-Cookie removed), 64 KiB chunks, the terminating `0\r\n\r\n` only on `complete`; on any other outcome it closes the socket without it. Content-Length over `max_bytes` → JSON `413 {"error": "too_large"}` before any body.
- Produces: audit `http_download_started` (`upstream_status`, `content_length`) and `http_download_finished` (`outcome`, `bytes`, `duration_ms`).
- Errors before the body: JSON with the existing `errclass` public labels (destination refused, connect failed, timeout), status 502, and the outcome recorded.

- [ ] **Step 1: Write failing tests** (local threaded upstream; read the relay with `http.client` and check `IncompleteRead` vs clean end):
  - `test_32mb_random_arrives_identical_with_flat_memory`: sha256 equal; `tracemalloc` peak during the transfer under 8 MB.
  - `test_secret_mid_body_and_across_chunk_boundary_cuts`: planted at offset 65536-5 and at 20 MB → incomplete read, outcome `credential_in_response`, audited, no byte of the form received.
  - `test_unbounded_upstream_cut_at_max` (no Content-Length, `max_bytes` set to 2 MB in the test config) → `too_large`, at most 2 MB received, incomplete.
  - `test_content_length_over_max_refused_before_body` → 413.
  - `test_upstream_stall_times_out` (patch per-read timeout to 1 s) → `upstream_timeout`.
  - `test_client_gone_stops_upstream`: client closes after 1 MB → outcome `client_gone`, upstream sees the connection closed, `broker._lock` free, no handler thread left after 5 s.
  - `test_upstream_4xx_body_relayed`: `X-Asb-Upstream-Status: 404`, body intact.
  - `test_session_download_updates_jar_and_counts_call` and `test_plan_download_sends_frozen_request`.
  - `test_redirect_not_followed_and_destination_guard_applies`.
- [ ] **Step 2: Run** `python -m pytest tests/test_downloads_relay.py -q` — fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new file, `tests/test_watchdog.py`, `tests/test_sessions.py`, `tests/test_plans*.py` — pass.
- [ ] **Step 5: Commit** `Downloads: relay the upstream body through the stream scanner, cut on a credential hit`.

### Task 8: `asb http -o FILE` in the Rust client

**Files:**
- Modify: `crates/asb-cli/src/cmd_http.rs` (`-o`), `crates/asb-client/src/lib.rs` (streaming GET with a header, returning a reader), help text in the shared help source used by `asb help http` and `asb guide`
- Test: `tests/test_cli_download.py` (new; Rust binary, `skipUnless(cargo)`), `cargo test -p asb-cli`

**Interfaces:**
- Consumes: the ticket result (Task 6), the relay (Task 7), `download_outcome`.
- Produces: `Client::stream_get(&self, path: &str, headers: &[(&str, &str)], timeout: Duration) -> Result<(u16, HashMap<String,String>, Box<dyn Read + Send>), Error>`.
- Behaviour: `-o FILE` sends `"download": true`; writes to `.<FILE>.asb-XXXXXX` (0600) beside FILE, fsync, rename only after the clean end; on failure deletes the temp file, asks `GET /v1/requests/{id}?wait=0` for `download_outcome`, prints `asb: download aborted: <fixed text per label>; nothing was written`, exits 3. `-o -` streams to stdout. Success: `HTTP <status>` and `asb: wrote N bytes to FILE` on stderr; exit 0 below 400 else `HTTP_ERROR`. `-o` with a `json:` capture → usage error exit 2. Fixed texts: `credential_in_response` → `the response contained the credential`; `too_large` → `the response is larger than the broker's download limit`; `upstream_error` → `the server's connection failed`; `upstream_timeout` → `the server stopped sending`; `client_gone`/unknown → `the transfer was interrupted`.

- [ ] **Step 1: Write failing tests**: `test_download_32mb_exact` (sha256), `test_abort_leaves_existing_file` (FILE pre-exists with known bytes; credential planted → bytes unchanged, no `.FILE.asb-*` left, exit 3, the credential message), `test_dash_o_stdout`, `test_json_capture_with_o_refused`, `test_session_download`.
- [ ] **Step 2: Run** `python -m pytest tests/test_cli_download.py -q` — fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new file, `cargo test -p asb-cli`, `python tools/run_tests_against_rust_cli.py`, `python tests/run_tests.py` — all pass.
- [ ] **Step 5: Commit** `asb http -o FILE: stream a response to a file, never leaving a partial one`.

### Task 9: Docs and the Python client notice

**Files:**
- Modify: `docs/reference.md` (`asb http -o`, http mode, sessions, plans, WebSocket sessions: binary bodies, `truncated`, `body_b64`, downloads, secret-values rule and `"secret": false`, `downloads` config, audit events, `ws_frame_withheld`)
- Modify: `docs/cli.md`, `docs/setup.md` (config example)
- Modify: `client/asb` (deprecation line, Global Constraints text)
- Test: `tests/test_cli_text_sync.py` (existing) keeps help text in sync

- [ ] **Step 1:** Write the doc sections; add the deprecation line to `client/asb`.
- [ ] **Step 2: Run** `python -m pytest tests/test_cli_text_sync.py -q` — pass; `python tools/run_tests_against_rust_cli.py` — pass (the deprecation line is Python-only stderr; update expectations that capture the Python client's stderr exactly).
- [ ] **Step 3: Commit** `Docs: binary-safe responses, downloads, one masking rule; deprecate the Python client`.
