# Always for sessions

**Status:** approved 2026-12-03 (short design).

## Why

Ryan wants to stop approving every HTTP or WebSocket session an agent opens on services he trusts it with
(sonarr, radarr). Single calls already have an **Always** button. A session open request offers only Approve and
Deny everywhere, because it is rated high by code: approving it approves calls nobody sees in advance. Session
rules (`http_session` / `ws_session`, `secret_broker/sessionrules.py`) already let a session open with no prompt
when a rule bounds its whole manifest, but the only way to make one is the Policies page form.

## Goal

An **Always** choice on a session card that stores a session rule on the credential, built from that card, so the
next session inside it opens with no prompt.

Non-goals: changing how sessions are rated; changing how session rules match or cap; Always from phone
notifications (push, Home Assistant, Telegram never create Always rules for any request).

Anti-goal: an Always that covers more than the human saw on the card.

## Approaches

- **Stored session rule (chosen).** The click stores an `http_session` / `ws_session` rule in the credential's
  `auto_rules` through the same parser and store the Policies form uses. Matching, caps, listing, revoking, expiry
  sweep and audit already exist.
- **Extend standing "Always" approvals (`standing.py`) to sessions.** Rejected: those cover a credential and mode
  with no hosts or caps, so the limits session rules already enforce would have to be rebuilt.
- **Rate GET-only sessions lower so normal auto-approval can open them.** Rejected: it would let general settings
  open sessions nobody specifically allowed.

## Decisions

- **Scope = this card, exactly (Ryan chose "A").** HTTP: the manifest's hosts as written and its methods. WebSocket:
  its scheme, host, port, the url's path as `path_prefix`, and `allow_query` only if the url has a query string
  (otherwise false). A later session asking for a host, method or path outside it prompts again.
- **Caps = this session's final limits**: the approval page's shortened ttl and call or frame cap when the human
  shortened them, else what the agent asked for (after the existing clamps).
- **Client = the requesting client**, the default of Always on single calls (`_rule_client`, `rule_scope`). The
  approval page's existing "any client" choice, if offered for Always, applies the same way.
- **No expiry.** Name: `Always: <credential> session` (or `… WebSocket session`), made unique within the credential
  by a short suffix if taken.
- **Where:** the Mac app (`offered_actions` adds `always` for `session` requests) and the approval page card.
  Token channels keep Approve and Deny (`may_create_always` is false for them).
- **The request is approved whatever happens to the rule**, like `_always_create`: the outcome is reported on the
  card / decide result (`applied`, `exists`, `not applied: <why>`) and audited (`auto_rule_created` with `by` =
  the approver, or the existing refusal events).
- **Not offered** (the card says why): internal credential, more than one credential, a client set to never
  auto-approve, a backend that cannot write metadata, or a manifest the session-rule parser would refuse.
- **Already covered:** if an existing rule on the credential already matches this manifest, Always just approves
  (`exists`), no second rule.
- **Session rules ignore the risk rating by design**, so the "never from a high request" rule of Always does not
  apply here. This is the one deliberate exception, and the docs say so.

## Left to the builder

The exact eligibility helper name, how the approval page labels the button, and how the stored rule's `by` and
`at` fields are filled (follow the Policies form).
