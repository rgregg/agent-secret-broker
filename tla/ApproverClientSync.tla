------------------------- MODULE ApproverClientSync -------------------------
(***************************************************************************)
(* Formal TLA+ model of the Rust approver client core                      *)
(* (crates/asb-approver-core/src/{feed.rs, oidc.rs, api.rs}) interacting   *)
(* with the broker's /v1/approver/* endpoints                              *)
(* (commit db189b2f4f75a66581b9a3427bc479964d89207d).                      *)
(*                                                                         *)
(* Code traceability:                                                      *)
(*   1. PendingFeed long-poll vs local decide/remove (feed.rs):            *)
(*       - PendingFeed::run (feed.rs:174-226):                             *)
(*           :177-183 reads since under state mutex                        *)
(*           :185-187 calls api.pending(since, wait) OUTSIDE mutex         *)
(*           :189-199 locks state mutex, calls accept(shared, &mut s, page)*)
(*       - PendingFeed::decide / remove (feed.rs:127-153):                 *)
(*           :133 api.decide(id, ...) succeeds (200/410/404)               *)
(*           :135 calls self.remove(id): drops id from s.last_page.requests*)
(*                AND removes id from s.notified_ids (:151), WITHOUT       *)
(*                advancing version or recording id as locally decided!    *)
(*       - accept (feed.rs:229-255):                                       *)
(*           :233 checks last.version == page.version &&                   *)
(*                last.requests == page.requests                           *)
(*           Because remove() mutated last.requests while keeping          *)
(*           last.version unchanged, an older in-flight pending() response *)
(*           with the same (or older) version and [R1] DIFFERS from        *)
(*           last.requests ([]), so accept() overwrites s.last_page with   *)
(*           [R1] AND re-emits NewlyNotified([R1]) (duplicate banner)!     *)
(*   2. OidcClient token refresh & sign_out / 401 retry (oidc.rs, api.rs): *)
(*       - ApiClient::authorized (api.rs:129-142):                         *)
(*           :130 token = access_token()                                   *)
(*           :131 first = send(&token) -> 401                              *)
(*           :135 fresh = refresh_after_401()  (does NOT pass `token`!)    *)
(*       - OidcClient::refresh (oidc.rs:235-289):                          *)
(*           :236-239 reads (seen, seen_epoch) under inner mutex           *)
(*           :240 locks refresh_lock                                       *)
(*           :245-251 checks epoch != seen_epoch and access_token != seen  *)
(*           :260-270 calls token_request() outside inner mutex            *)
(*           :271-275 re-checks i.epoch != epoch before installing fresh!  *)
(*       - OidcClient::sign_out / exchange (oidc.rs:207-233):              *)
(*           Bumps inner.epoch += 1 under inner mutex.                     *)
(***************************************************************************)

EXTENDS Naturals

CONSTANTS
    FIX_MODEL   \* FALSE = actual code; TRUE = modeled fix

Callers == {"c1", "c2"}

VARIABLES
    \* --- Part 1: PendingFeed (feed.rs) ---
    broker_has_r1,     \* TRUE while R1 is pending on broker
    broker_ver,        \* Nat: broker AppFeed version
    feed_ver,          \* Nat: s.last_page.version
    feed_has_r1,       \* TRUE if R1 is in s.last_page.requests
    feed_notified_r1,  \* TRUE if R1 is in s.notified_ids
    feed_decided_r1,   \* Fix: set of locally decided ids / min accepted version
    poll_pc,           \* "idle" | "in_flight" | "done"
    poll_snap_ver,     \* broker_ver observed by in-flight pending() HTTP response
    poll_snap_has_r1,  \* broker_has_r1 observed by in-flight pending() HTTP response
    user_decided,      \* TRUE once decide("R1") succeeded & called remove("R1")
    banner_count,      \* how many times NewlyNotified([R1]) was emitted (starts at 1)
    r1_resurrected,    \* witness: R1 re-appeared in feed_has_r1 after user_decided

    \* --- Part 2: OidcClient + ApiClient::authorized (oidc.rs, api.rs) ---
    \* Tokens represented by integer generation: 0 = signed out, 1 = T1 (expired on broker), 2 = T2 (valid), 3 = T3
    tok,               \* current OidcClient.inner.tokens generation (0 = None)
    epoch,             \* OidcClient.inner.epoch
    refresh_lock_owner,\* "NONE" | "c1" | "c2"
    idp_refreshes,     \* total POST /token refresh requests sent to IdP
    caller_pc,         \* [Callers -> "init" | "got_401" | "read_seen" | "holding_rlock" | "done"]
    caller_sent_tok,   \* [Callers -> Nat] token sent in first request
    caller_seen_tok,   \* [Callers -> Nat] `seen` read at oidc.rs:238
    caller_seen_epoch, \* [Callers -> Nat] `seen_epoch` read at oidc.rs:238
    signed_out_once,   \* TRUE if sign_out() ran
    clobbered_signout  \* witness: refresh installed a token after sign_out()

vars == <<broker_has_r1, broker_ver, feed_ver, feed_has_r1, feed_notified_r1,
          feed_decided_r1, poll_pc, poll_snap_ver, poll_snap_has_r1, user_decided,
          banner_count, r1_resurrected,
          tok, epoch, refresh_lock_owner, idp_refreshes, caller_pc, caller_sent_tok,
          caller_seen_tok, caller_seen_epoch, signed_out_once, clobbered_signout>>

Init ==
    \* Part 1 starts with R1 pending on broker (ver 1), already fetched & notified once by feed
    /\ broker_has_r1 = TRUE
    /\ broker_ver = 1
    /\ feed_ver = 1
    /\ feed_has_r1 = TRUE
    /\ feed_notified_r1 = TRUE
    /\ feed_decided_r1 = FALSE
    /\ poll_pc = "idle"
    /\ poll_snap_ver = 0
    /\ poll_snap_has_r1 = FALSE
    /\ user_decided = FALSE
    /\ banner_count = 1
    /\ r1_resurrected = FALSE
    \* Part 2 starts signed in with T1 (which has just expired at the broker -> 401)
    /\ tok = 1
    /\ epoch = 0
    /\ refresh_lock_owner = "NONE"
    /\ idp_refreshes = 0
    /\ caller_pc = [c \in Callers |-> "init"]
    /\ caller_sent_tok = [c \in Callers |-> 0]
    /\ caller_seen_tok = [c \in Callers |-> 0]
    /\ caller_seen_epoch = [c \in Callers |-> 0]
    /\ signed_out_once = FALSE
    /\ clobbered_signout = FALSE

\* ===========================================================================
\* Part 1: PendingFeed::run vs PendingFeed::decide / remove (feed.rs)
\* ===========================================================================
\* Feed thread sends pending(since) and receives broker's response (before user decides)
Feed_PollReceivesResponse ==
    /\ poll_pc = "idle"
    /\ poll_pc' = "in_flight"
    /\ poll_snap_ver' = broker_ver
    /\ poll_snap_has_r1' = broker_has_r1
    /\ UNCHANGED <<broker_has_r1, broker_ver, feed_ver, feed_has_r1, feed_notified_r1,
                   feed_decided_r1, user_decided, banner_count, r1_resurrected,
                   tok, epoch, refresh_lock_owner, idp_refreshes, caller_pc,
                   caller_sent_tok, caller_seen_tok, caller_seen_epoch,
                   signed_out_once, clobbered_signout>>

\* User clicks Approve/Deny on R1 -> broker decides & bumps version -> feed.remove("R1")
Feed_UserDecideAndRemove ==
    /\ ~user_decided
    /\ broker_has_r1 = TRUE
    /\ broker_has_r1' = FALSE
    /\ broker_ver' = broker_ver + 1
    /\ user_decided' = TRUE
    /\ feed_has_r1' = FALSE               \* feed.rs:149 retain(|r| r.id != id)
    /\ feed_notified_r1' = IF FIX_MODEL THEN feed_notified_r1 ELSE FALSE  \* feed.rs:151 removes id!
    /\ feed_decided_r1' = IF FIX_MODEL THEN TRUE ELSE FALSE
    /\ UNCHANGED <<feed_ver, poll_pc, poll_snap_ver, poll_snap_has_r1,
                   banner_count, r1_resurrected,
                   tok, epoch, refresh_lock_owner, idp_refreshes, caller_pc,
                   caller_sent_tok, caller_seen_tok, caller_seen_epoch,
                   signed_out_once, clobbered_signout>>

\* Feed thread acquires mutex and calls accept(page) with its in-flight response
Feed_AcceptResponse ==
    /\ poll_pc = "in_flight"
    /\ poll_pc' = "done"
    /\ IF FIX_MODEL THEN
           \* Fix: ignore stale version (poll_snap_ver <= feed_ver when locally mutated)
           \*      and filter out locally decided ids until broker version advances past them
           IF poll_snap_ver < feed_ver \/ (poll_snap_ver = feed_ver /\ feed_decided_r1) THEN
               UNCHANGED <<feed_ver, feed_has_r1, feed_notified_r1, banner_count, r1_resurrected>>
           ELSE
               /\ feed_ver' = poll_snap_ver
               /\ feed_has_r1' = (poll_snap_has_r1 /\ ~feed_decided_r1)
               /\ feed_notified_r1' = (poll_snap_has_r1 /\ ~feed_decided_r1)
               /\ banner_count' = IF poll_snap_has_r1 /\ ~feed_decided_r1 /\ ~feed_notified_r1
                                  THEN banner_count + 1 ELSE banner_count
               /\ r1_resurrected' = (user_decided /\ poll_snap_has_r1 /\ ~feed_decided_r1)
       ELSE
           \* Actual code (feed.rs:233): only skips if last.version == page.version && last.requests == page.requests!
           IF feed_ver = poll_snap_ver /\ feed_has_r1 = poll_snap_has_r1 THEN
               UNCHANGED <<feed_ver, feed_has_r1, feed_notified_r1, banner_count, r1_resurrected>>
           ELSE
               /\ feed_ver' = poll_snap_ver
               /\ feed_has_r1' = poll_snap_has_r1
               /\ feed_notified_r1' = poll_snap_has_r1
               /\ banner_count' = IF poll_snap_has_r1 /\ ~feed_notified_r1
                                  THEN banner_count + 1 ELSE banner_count
               /\ r1_resurrected' = (user_decided /\ poll_snap_has_r1)
    /\ UNCHANGED <<broker_has_r1, broker_ver, feed_decided_r1, poll_snap_ver,
                   poll_snap_has_r1, user_decided,
                   tok, epoch, refresh_lock_owner, idp_refreshes, caller_pc,
                   caller_sent_tok, caller_seen_tok, caller_seen_epoch,
                   signed_out_once, clobbered_signout>>

\* ===========================================================================
\* Part 2: OidcClient::refresh + ApiClient::authorized + sign_out (oidc.rs, api.rs)
\* ===========================================================================
\* Caller c reads current access_token (T1) and sends HTTP request, getting 401
Caller_SendAndGet401(c) ==
    /\ caller_pc[c] = "init"
    /\ tok = 1
    /\ caller_sent_tok' = [caller_sent_tok EXCEPT ![c] = tok]
    /\ caller_pc' = [caller_pc EXCEPT ![c] = "got_401"]
    /\ UNCHANGED <<broker_has_r1, broker_ver, feed_ver, feed_has_r1, feed_notified_r1,
                   feed_decided_r1, poll_pc, poll_snap_ver, poll_snap_has_r1, user_decided,
                   banner_count, r1_resurrected,
                   tok, epoch, refresh_lock_owner, idp_refreshes,
                   caller_seen_tok, caller_seen_epoch, signed_out_once, clobbered_signout>>

\* Caller c enters refresh_after_401() -> refresh() (oidc.rs:236-239)
\* BUG: actual code does NOT pass caller_sent_tok[c], so it reads the CURRENT `tok`!
Caller_RefreshReadSeen(c) ==
    /\ caller_pc[c] = "got_401"
    /\ caller_seen_tok' = [caller_seen_tok EXCEPT ![c] =
           IF FIX_MODEL THEN caller_sent_tok[c] ELSE tok]
    /\ caller_seen_epoch' = [caller_seen_epoch EXCEPT ![c] = epoch]
    /\ caller_pc' = [caller_pc EXCEPT ![c] = "read_seen"]
    /\ UNCHANGED <<broker_has_r1, broker_ver, feed_ver, feed_has_r1, feed_notified_r1,
                   feed_decided_r1, poll_pc, poll_snap_ver, poll_snap_has_r1, user_decided,
                   banner_count, r1_resurrected,
                   tok, epoch, refresh_lock_owner, idp_refreshes, caller_sent_tok,
                   signed_out_once, clobbered_signout>>

\* Caller c acquires refresh_lock (oidc.rs:240-252):
\*   If epoch != seen_epoch -> return current/SignInRequired (no IdP call)
\*   If tok # 0 /\ tok # seen -> return current (coalesced, no IdP call)
\*   Else -> hold refresh_lock and call IdP token_request (oidc.rs:260)
Caller_AcquireRefreshLock(c) ==
    /\ caller_pc[c] = "read_seen"
    /\ refresh_lock_owner = "NONE"
    /\ IF epoch # caller_seen_epoch[c] \/ (tok # 0 /\ tok # caller_seen_tok[c]) \/ tok = 0 THEN
           /\ caller_pc' = [caller_pc EXCEPT ![c] = "done"]
           /\ UNCHANGED <<refresh_lock_owner, idp_refreshes>>
       ELSE
           /\ refresh_lock_owner' = c
           /\ idp_refreshes' = idp_refreshes + 1
           /\ caller_pc' = [caller_pc EXCEPT ![c] = "holding_rlock"]
    /\ UNCHANGED <<broker_has_r1, broker_ver, feed_ver, feed_has_r1, feed_notified_r1,
                   feed_decided_r1, poll_pc, poll_snap_ver, poll_snap_has_r1, user_decided,
                   banner_count, r1_resurrected,
                   tok, epoch, caller_sent_tok, caller_seen_tok, caller_seen_epoch,
                   signed_out_once, clobbered_signout>>

\* Caller c finishes IdP token_request and re-acquires inner mutex (oidc.rs:271-282)
\* Checks i.epoch == seen_epoch before installing new token!
Caller_FinishRefresh(c) ==
    /\ caller_pc[c] = "holding_rlock"
    /\ refresh_lock_owner = c
    /\ refresh_lock_owner' = "NONE"
    /\ caller_pc' = [caller_pc EXCEPT ![c] = "done"]
    /\ IF epoch = caller_seen_epoch[c] THEN
           /\ tok' = tok + 1
           /\ clobbered_signout' = signed_out_once
       ELSE
           \* Epoch moved (sign_out ran while refresh was in flight): discard result!
           UNCHANGED <<tok, clobbered_signout>>
    /\ UNCHANGED <<broker_has_r1, broker_ver, feed_ver, feed_has_r1, feed_notified_r1,
                   feed_decided_r1, poll_pc, poll_snap_ver, poll_snap_has_r1, user_decided,
                   banner_count, r1_resurrected,
                   epoch, idp_refreshes, caller_sent_tok, caller_seen_tok,
                   caller_seen_epoch, signed_out_once>>

\* User signs out concurrently (oidc.rs:224-233): bumps epoch, clears tokens
User_SignOut ==
    /\ ~signed_out_once
    /\ signed_out_once' = TRUE
    /\ epoch' = epoch + 1
    /\ tok' = 0
    /\ UNCHANGED <<broker_has_r1, broker_ver, feed_ver, feed_has_r1, feed_notified_r1,
                   feed_decided_r1, poll_pc, poll_snap_ver, poll_snap_has_r1, user_decided,
                   banner_count, r1_resurrected,
                   refresh_lock_owner, idp_refreshes, caller_pc, caller_sent_tok,
                   caller_seen_tok, caller_seen_epoch, clobbered_signout>>

DoneStutter ==
    /\ poll_pc = "done"
    /\ user_decided
    /\ \A c \in Callers : caller_pc[c] \in {"init", "done"}
    /\ UNCHANGED vars

Next ==
    \/ Feed_PollReceivesResponse
    \/ Feed_UserDecideAndRemove
    \/ Feed_AcceptResponse
    \/ \E c \in Callers :
         \/ Caller_SendAndGet401(c)
         \/ Caller_RefreshReadSeen(c)
         \/ Caller_AcquireRefreshLock(c)
         \/ Caller_FinishRefresh(c)
    \/ User_SignOut
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------
\* 1. Verified safe in actual code: epoch guard prevents refresh from clobbering sign_out!
NoSignOutClobber == ~clobbered_signout

\* 2. VIOLATED in actual code (feed.rs:151, 233): in-flight poll resurrects decided request!
NoResurrectedDecidedRequest == ~r1_resurrected

\* 3. VIOLATED in actual code (feed.rs:151, 242): duplicate NewlyNotified banner for decided R1!
NoDuplicateBanner == banner_count <= 1

\* 4. VIOLATED in actual code (api.rs:135, oidc.rs:345): stale 401 triggers 2nd IdP refresh!
AtMostOneRefreshForExpiredT1 == idp_refreshes <= 1

=============================================================================
