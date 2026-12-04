# Always for Sessions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An **Always** choice on HTTP and WebSocket session cards (approval page and Mac app) that approves the
session and stores an `http_session` / `ws_session` rule on the credential bounded by exactly that card, so later
sessions inside it open with no prompt.

**Architecture:** Reuse the stored session rules (`sessionrules.py`, `uirules.UiRulesMixin.add_auto_rule`). The
broker gains one eligibility check and one creator for session requests; `decide_via` routes `always` on a session
to that creator instead of `_always_create`. The approval page cards and the app's offered actions show the choice
when the check passes. Matching, caps, listing, revoking and audit are unchanged.

**Tech Stack:** Python 3 stdlib broker (`secret_broker/`), unittest suite (`python -m pytest tests`), SwiftUI app
(`macos/ASBApprover`, compiled only by macOS CI).

**Spec:** `docs/superpowers/specs/2026-12-03-session-always-design.md`

## Global Constraints

- The rule covers exactly the card: HTTP `hosts` = `req.spec["hosts"]` as written, `methods` = `req.spec["methods"]`;
  WebSocket `scheme`, `host`, `port` from the spec, `path_prefix` = the path part of `req.spec["target"]`,
  `allow_query` = whether `target` has a `?`.
- Caps = `req.spec["final"]` (the approved, possibly shortened, `(ttl_s, max_calls)`): `max_ttl_s`, and `max_calls`
  (HTTP) or `max_frames` (WebSocket).
- Client = the requesting client unless `rule_scope == "any"` (`Broker._rule_client`). No expiry.
- Name `Always: <credential> session` (HTTP) / `Always: <credential> WebSocket session`, at most `autorules.MAX_NAME`
  (80) characters; if the name is taken on the credential (case-insensitive), append ` (2)`, ` (3)`, … up to ` (9)`.
- The request is approved whatever happens to the rule. `req.always` ends as `applied`, `exists` or
  `not applied: <why>`, exactly like `_always_create`.
- Token channels (push, ha, telegram) never create it: `decide_via` already forces `always=False` for them.
- `always == "script"` on a session is malformed: 400, nothing claimed. Grants and SSH rules on a session stay 400.
- No secret, cookie or agent-supplied text (purpose) goes into the rule, its name, a log line or an audit event.

## Review Focus

- A session whose limits the approver shortened on the card: the rule must carry the shortened caps, not the asked ones.
- A second Always on a session an existing rule (config or stored) already covers with the same final limits: `exists`, no second rule.
- The legacy shared-key client: never offered (a rule can never match it).
- A WebSocket target whose path a rule cannot hold (dot segment, `%`, `;`): not offered, and the card says why.
- A rule name collision (`Always: sonarr session` already stored): a suffixed name, not a refusal.

---

### Task 1: Broker — eligibility, rule fields and creation

**Files:**
- Modify: `secret_broker/sessions.py` (`SessionsMixin`: new methods), `secret_broker/broker.py` (`decide_via` session branch and the `if always:` dispatch, ~L4349 and ~L4395), `secret_broker/uirules.py` (`add_auto_rule` gains `channel="policies"`, used in its `who` dict and the `auto_rule_created` log)
- Test: `tests/test_session_always.py` (new; build on `HttpRuleBase` from `tests/test_session_auto_approve.py` and `WsBase` from `tests/test_ws_sessions.py`)

**Interfaces:**
- Produces, on `SessionsMixin`:
  - `session_always_eligibility(self, req) -> tuple[bool, str]` — reason text shown to the approver when not ok.
    Not ok when: `req.mode != "session"`; `self._internal_hit(req.names)` is not None; the client is the legacy key
    or not active (`not clients_mod.ID_RE.fullmatch(cid) or not self.clients.is_active(cid)`);
    `self.client_never_auto(cid)`; `"set_meta" not in self.backend.capabilities`; the credential already has
    `autorules.MAX_STORED` stored rules; or `sessionrules.parse` refuses the fields built from the asked limits.
  - `session_always_fields(self, req, limits) -> dict` — the `add_auto_rule` `fields` dict (`mode`, the mode's keys
    from `sessionrules.KEYS`, `name` left to the creator) for `limits = (ttl_s, calls)`.
  - `_session_always_create(self, req, actor, channel, who, rule_scope="client") -> None` — sets `req.always`.
    Order: eligibility (else `not applied: <why>` and audit `policy_change_refused` as `_always_create` does);
    covered check `autorules.find(self.auto_rules + stored, mode, req.names, {**req.spec, "ttl_s": f[0],
    "max_calls": f[1]}, req.client)` whose `sessionrules.within(...) == req.spec["final"]` → `exists`; else pick
    the name and call `self.add_auto_rule(name, fields, "never", True, actor, peer=who.get("approver_peer"),
    client_ip=who.get("approver_ip"), channel=channel)` with `fields["client"] = self._rule_client(req, rule_scope)`;
    `created` → `applied`; `refused`/`failed` → `not applied: <message>`.
- `decide_via`: in the `req.mode == "session"` branch, `always` no longer refuses; `always == "script"` does (400).
  After the claim: `if always: (self._session_always_create if req.mode == "session" else self._always_create)(...)`.

- [ ] **Step 1: Write the failing tests** in `tests/test_session_always.py`:
  - `test_dashboard_always_approves_and_stores_the_card`: HTTP session asked with hosts `[self.hp()]`, methods
    `["GET","HEAD"]`, ttl 600, calls 40; `decide_via("dashboard", id, "approve", "ryan", always=True,
    session_limits={"ttl_s": 300, "max_calls": None})` → 200; `req.always == "applied"`; the credential's stored
    rule has `mode == "http_session"`, `hosts == (self.hp(),)`, `methods == {"GET","HEAD"}`, `max_ttl_s == 300`,
    `max_calls == 40`, `clients` == the box client only, `expires_at is None`, name `Always: unifi session`; the
    session is open.
  - `test_next_session_inside_opens_without_prompt` / `test_wider_session_prompts`: after the above, the same ask
    is approved via `auto_rule_used`; one asking for `POST` stays pending (positive control in the same test).
  - `test_shortened_card_caps_the_rule` (Review Focus 1, covered by the first test's ttl assertion; add calls).
  - `test_already_covered_is_exists`: a second Always on an identical ask → `exists`, still one stored rule.
  - `test_name_taken_gets_suffix`: pre-store a rule named `Always: unifi session` for another host set → new rule
    named `Always: unifi session (2)`.
  - `test_not_offered_reasons`: legacy key, `never` auto client, backend without `set_meta`, internal credential →
    `session_always_eligibility` false with a reason; approving with `always=True` still approves, `req.always`
    starts with `not applied:` and no rule is stored.
  - `test_token_channel_never_creates`: `decide_via("push", …, always=True)` with a valid token approves and stores nothing.
  - `test_script_always_is_400`: `always="script"` → 400, request still pending.
  - `test_ws_always`: WebSocket ask (`WsBase`), target `/api/websocket` → stored `ws_session` rule with that
    `path_prefix`, `allow_query False`, `max_calls` = frames; a target with `/a/../b` → not offered.
  - `test_audit_names_channel`: `auto_rule_created` has `channel == "dashboard"`, `created_by == "ryan"`, and no
    purpose text anywhere in the event.

- [ ] **Step 2: Run** `python -m pytest tests/test_session_always.py -q` — Expected: FAIL (`session_always_eligibility` missing / 400 on always).

- [ ] **Step 3: Implement** the three `SessionsMixin` methods, the `channel` parameter on `add_auto_rule`, and the
  two `decide_via` edits. Build WebSocket fields from `req.spec["target"].partition("?")`.

- [ ] **Step 4: Run** `python -m pytest tests/test_session_always.py tests/test_sessions.py tests/test_ws_sessions.py tests/test_session_auto_approve.py tests/test_ui_auto_rules.py -q` — Expected: PASS. Update any existing test that asserted "always on a session is 400" to the new behavior (dashboard/link/app) and keep it for token channels.

- [ ] **Step 5: Commit** `git commit -m "Sessions: Always stores a session rule bounded by the card"`

### Task 2: Approval page — the Always chip and the result text

**Files:**
- Modify: `secret_broker/sessions.py` and `secret_broker/wssessions.py` (`actions_html`), `secret_broker/broker.py` (link-channel result page for sessions, ~L8957)
- Test: `tests/test_session_always.py` (page tests)

**Interfaces:**
- Consumes: `broker.session_always_eligibility(req)`, `sessionrules.describe`-style text from Task 1 fields.
- `actions_html(broker, req)` keeps the limits box and Approve/Deny, and adds, when eligible, a
  `<details class=alw><summary class='chip always'>Always</summary>` whose confirm button is
  `name=decision value=approve_always` (inside the same form, so the limit inputs apply). Confirm text:
  "Approve this session, and open later sessions for <client> on these hosts with these methods, up to the limits
  above, without asking? Revoke it on <credential Policies link>." When not eligible: a muted
  `Always not offered: <why>.` line. The old "Always needs you: no standing approval, grant or Always covers a
  session" sentence is replaced by one that says a matching session rule can open it without asking.

- [ ] **Step 1: Write the failing tests**: the dashboard card for an eligible HTTP and WS session contains
  `value=approve_always`; an ineligible one (never-auto client) contains `Always not offered` and no
  `approve_always`; posting `/decide` with `decision=approve_always` and `session_ttl_min=5` redirects with
  `note=always` and stores a rule with `max_ttl_s == 300`; the approval-link page approve with `approve_always`
  says the rule was saved and links the Policies page.
- [ ] **Step 2: Run** `python -m pytest tests/test_session_always.py -q` — Expected: FAIL.
- [ ] **Step 3: Implement** the chip in both `actions_html` functions and the link page text (reuse
  `req.always in ("applied","exists")`).
- [ ] **Step 4: Run** the Task 1 test list — Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Approval page: Always on session cards"`

### Task 3: Mac app — offer Always on sessions

**Files:**
- Modify: `secret_broker/approver_api.py` (`offered_actions`), `macos/ASBApprover/Sources/RequestRow.swift` (`alwaysMessage`)
- Test: `tests/test_approver_feed.py`

**Interfaces:**
- `offered_actions`: for `req.mode == "session"`, `["deny", "approve"]` plus `"always"` when
  `broker.session_always_eligibility(req)[0]`.
- `alwaysMessage` for a request whose `mode == "session"`: "Approve this session for <client> now, and open later
  sessions on the same hosts and methods, up to these limits, without asking?"

- [ ] **Step 1: Write the failing test**: replace `test_session_can_be_approved_in_the_app` expectations with
  `["deny","approve","always"]` for http and ws; add a never-auto client case → `["deny","approve"]`; an app
  decide `{"decision":"approve","always":true}` on a session → 200 and a stored rule.
- [ ] **Step 2: Run** `python -m pytest tests/test_approver_feed.py -q` — Expected: FAIL.
- [ ] **Step 3: Implement** both changes.
- [ ] **Step 4: Run** `python -m pytest tests/test_approver_feed.py tests/test_approver_http.py -q` — Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "macOS app: Always on session requests"`

### Task 4: Docs and invariants

**Files:**
- Modify: `docs/reference.md` (HTTP sessions "Opening needs a human…", WebSocket sessions, "Auto-approving
  sessions", approver app actions), `secret_broker/sessions.py` and `secret_broker/wssessions.py` module docstrings,
  `secret_broker/sessionrules.py` docstring (rules can also come from a card's Always).

- [ ] **Step 1:** Say: Always on a session card (approval page, app) stores a session rule bounded by that card
  (hosts, methods / path, final limits, requesting client, no expiry); notifications cannot; it is the one Always
  made from a high request, because a session rule ignores risk by design; revoke on the credential's Policies page.
- [ ] **Step 2: Run** the full suite `python -m pytest tests -q -x -n auto` (or without `-n` if xdist is absent) — Expected: PASS.
- [ ] **Step 3: Commit** `git commit -m "Docs: Always for sessions"`
