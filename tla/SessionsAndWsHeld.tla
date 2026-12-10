------------------------- MODULE SessionsAndWsHeld -------------------------
(***************************************************************************)
(* Formal TLA+ model of HTTP/WS session lifecycle, client disable/enable   *)
(* races, WS held-message request initialization race, and download ticket *)
(* redemption/waiter liveness                                              *)
(* (commit db189b2f4f75a66581b9a3427bc479964d89207d).                      *)
(*                                                                         *)
(* Code traceability:                                                      *)
(*   1. HTTP session open vs client disable/enable:                        *)
(*       SessionsMixin._session_open  (sessions.py:1414-1447)              *)
(*         :1420 checks clients.is_active(cid) OUTSIDE _sess_lock          *)
(*         :1434-1443 acquires _sess_lock and inserts Session into _sess   *)
(*           WITHOUT re-checking clients.is_active(cid)!                   *)
(*       ClientsMixin.disable_client  (clients.py:886-896)                 *)
(*         :889 clients.disable(cid) -> is_active becomes FALSE            *)
(*         :892 _deny_client_pending(cid) (skips status == "deciding")     *)
(*         :893 revoke_client_sessions(cid) (sweeps _sess under _sess_lock)*)
(*       ClientsMixin.enable_client   (clients.py:898-903)                 *)
(*   2. WebSocket held message (_ws_hold) vs decide_via:                   *)
(*       WsMixin._ws_hold             (wssessions.py:1301-1359)            *)
(*         :1324 s.held = _RESERVED (under s.lock)                         *)
(*         :1338 req = _enqueue_request("ws_message", ...)                 *)
(*           -> req is immediately in _by_id with status="pending" AND     *)
(*              routing=FALSE (broker.py:2285)!                            *)
(*         :1344 req.ws_frame, req.ws_shown, req.ws_session = text,shown,s *)
(*         :1345-1348 with s.lock: s.held = req; dead = s.dead             *)
(*       Broker.decide_via            (broker.py:4565-4750)                *)
(*         Can approve or deny req as soon as :1338 puts it in _by_id!     *)
(*       WsMixin._ws_held_finished    (wssessions.py:1378-1386)            *)
(*         :1381 s = getattr(req, "ws_session", None) -> None if raced!    *)
(*         :1383-1386 s.denied_types.add(type) & _meter_refusal SKIPPED!   *)
(*       WsMixin._ws_message_send     (wssessions.py:1388-1404)            *)
(*         :1392 s, text = getattr(req, "ws_session"), getattr("ws_frame") *)
(*         :1394 if s is None or text is None: raises SessionError!        *)
(*   3. Download ticket late-redeem wakeup:                                *)
(*       downloads.Tickets.redeem     (downloads.py:125-147)               *)
(*         :137-139 if now >= ent["expires"]: pops ticket, returns None,   *)
(*           WITHOUT calling self._changed.notify_all()!                   *)
(*       downloads.Tickets.wait_outcome (downloads.py:180-189)             *)
(*         Waits on self._changed while _pending(rid)!                     *)
(***************************************************************************)

EXTENDS Naturals

CONSTANTS
    FIX_MODEL   \* FALSE = actual code; TRUE = modeled fix

VARIABLES
    \* Part 1: HTTP session open vs disable/enable
    client_state,      \* "active" | "disabled" | "reenabled"
    disable_swept,     \* TRUE after disable_client ran revoke_client_sessions
    open_pc,           \* "idle" | "checked_active" | "done"
    sess_open,         \* TRUE if session is in self._sess
    zombie_sess_after_disable,

    \* Part 2: WS held message initialization race
    ws_hold_pc,        \* "idle" | "enqueued" | "attached" | "done"
    ws_req_status,     \* "none" | "pending" | "deciding" | "approved" | "denied" | "failed"
    ws_fields_ready,   \* TRUE once req.ws_frame & req.ws_session are assigned
    ws_denied_type_recorded,  \* TRUE if s.denied_types.add(mtype) ran on deny
    ws_send_failed_missing_fields,

    \* Part 3: Download ticket late-redeem wakeup
    dl_state,          \* "issued" | "expired_dropped" | "redeemed"
    dl_waiter,         \* "waiting" | "woken"
    dl_now_past_ttl    \* TRUE once clock >= ent["expires"]

vars == <<client_state, disable_swept, open_pc, sess_open, zombie_sess_after_disable,
          ws_hold_pc, ws_req_status, ws_fields_ready, ws_denied_type_recorded,
          ws_send_failed_missing_fields, dl_state, dl_waiter, dl_now_past_ttl>>

Init ==
    /\ client_state = "active"
    /\ disable_swept = FALSE
    /\ open_pc = "idle"
    /\ sess_open = FALSE
    /\ zombie_sess_after_disable = FALSE
    /\ ws_hold_pc = "idle"
    /\ ws_req_status = "none"
    /\ ws_fields_ready = FALSE
    /\ ws_denied_type_recorded = FALSE
    /\ ws_send_failed_missing_fields = FALSE
    /\ dl_state = "issued"
    /\ dl_waiter = "waiting"
    /\ dl_now_past_ttl = FALSE

\* --- Part 1: _session_open vs disable_client / enable_client ---
SessionOpen_CheckActive ==
    /\ open_pc = "idle"
    /\ client_state \in {"active", "reenabled"}
    /\ open_pc' = "checked_active"
    /\ UNCHANGED <<client_state, disable_swept, sess_open, zombie_sess_after_disable,
                   ws_hold_pc, ws_req_status, ws_fields_ready, ws_denied_type_recorded,
                   ws_send_failed_missing_fields, dl_state, dl_waiter, dl_now_past_ttl>>

SessionOpen_Insert ==
    /\ open_pc = "checked_active"
    /\ open_pc' = "done"
    /\ IF FIX_MODEL THEN
           \* Fix: re-check clients.is_active(cid) under _sess_lock before inserting
           IF client_state \in {"active", "reenabled"} THEN
               /\ sess_open' = TRUE
               /\ zombie_sess_after_disable' = zombie_sess_after_disable
           ELSE
               /\ UNCHANGED <<sess_open, zombie_sess_after_disable>>
       ELSE
           \* Actual code (sessions.py:1434-1443): does NOT re-check is_active under _sess_lock!
           /\ sess_open' = TRUE
           /\ zombie_sess_after_disable' = (disable_swept /\ client_state = "disabled")
    /\ UNCHANGED <<client_state, disable_swept,
                   ws_hold_pc, ws_req_status, ws_fields_ready, ws_denied_type_recorded,
                   ws_send_failed_missing_fields, dl_state, dl_waiter, dl_now_past_ttl>>

Client_Disable ==
    /\ client_state = "active"
    /\ client_state' = "disabled"
    /\ disable_swept' = TRUE
    /\ sess_open' = FALSE   \* revoke_client_sessions removes sessions currently in _sess
    /\ UNCHANGED <<open_pc, zombie_sess_after_disable,
                   ws_hold_pc, ws_req_status, ws_fields_ready, ws_denied_type_recorded,
                   ws_send_failed_missing_fields, dl_state, dl_waiter, dl_now_past_ttl>>

Client_Enable ==
    /\ client_state = "disabled"
    /\ client_state' = "reenabled"
    /\ UNCHANGED <<disable_swept, open_pc, sess_open, zombie_sess_after_disable,
                   ws_hold_pc, ws_req_status, ws_fields_ready, ws_denied_type_recorded,
                   ws_send_failed_missing_fields, dl_state, dl_waiter, dl_now_past_ttl>>

\* --- Part 2: _ws_hold vs decide_via ---
WsHold_Enqueue ==
    /\ ws_hold_pc = "idle"
    /\ ws_hold_pc' = "enqueued"
    /\ ws_req_status' = "pending"
    \* Fix: attach ws_frame/ws_shown/ws_session BEFORE inserting into _by_id (or set routing=True)
    /\ ws_fields_ready' = IF FIX_MODEL THEN TRUE ELSE FALSE
    /\ UNCHANGED <<client_state, disable_swept, open_pc, sess_open, zombie_sess_after_disable,
                   ws_denied_type_recorded, ws_send_failed_missing_fields,
                   dl_state, dl_waiter, dl_now_past_ttl>>

WsHold_AttachFields ==
    /\ ws_hold_pc = "enqueued"
    /\ ws_hold_pc' = "done"
    /\ ws_fields_ready' = TRUE
    /\ UNCHANGED <<client_state, disable_swept, open_pc, sess_open, zombie_sess_after_disable,
                   ws_req_status, ws_denied_type_recorded, ws_send_failed_missing_fields,
                   dl_state, dl_waiter, dl_now_past_ttl>>

WsDecide_Deny ==
    /\ ws_req_status = "pending"
    /\ ws_req_status' = "denied"
    \* _ws_held_finished (wssessions.py:1381-1386): only records denied_types if ws_session is set!
    /\ ws_denied_type_recorded' = ws_fields_ready
    /\ UNCHANGED <<client_state, disable_swept, open_pc, sess_open, zombie_sess_after_disable,
                   ws_hold_pc, ws_fields_ready, ws_send_failed_missing_fields,
                   dl_state, dl_waiter, dl_now_past_ttl>>

WsDecide_Approve ==
    /\ ws_req_status = "pending"
    /\ IF ws_fields_ready THEN
           /\ ws_req_status' = "approved"
           /\ UNCHANGED ws_send_failed_missing_fields
       ELSE
           \* _ws_message_send (wssessions.py:1392-1395): s is None or text is None -> fails!
           /\ ws_req_status' = "failed"
           /\ ws_send_failed_missing_fields' = TRUE
    /\ UNCHANGED <<client_state, disable_swept, open_pc, sess_open, zombie_sess_after_disable,
                   ws_hold_pc, ws_fields_ready, ws_denied_type_recorded,
                   dl_state, dl_waiter, dl_now_past_ttl>>

\* --- Part 3: Download ticket late redeem vs wait_outcome ---
Dl_ExpireTime ==
    /\ dl_now_past_ttl = FALSE
    /\ dl_now_past_ttl' = TRUE
    /\ UNCHANGED <<client_state, disable_swept, open_pc, sess_open, zombie_sess_after_disable,
                   ws_hold_pc, ws_req_status, ws_fields_ready, ws_denied_type_recorded,
                   ws_send_failed_missing_fields, dl_state, dl_waiter>>

Dl_RedeemLate ==
    /\ dl_state = "issued"
    /\ dl_now_past_ttl = TRUE
    /\ dl_state' = "expired_dropped"
    \* Actual code (downloads.py:137-139): does NOT call self._changed.notify_all()!
    /\ dl_waiter' = IF FIX_MODEL THEN "woken" ELSE dl_waiter
    /\ UNCHANGED <<client_state, disable_swept, open_pc, sess_open, zombie_sess_after_disable,
                   ws_hold_pc, ws_req_status, ws_fields_ready, ws_denied_type_recorded,
                   ws_send_failed_missing_fields, dl_now_past_ttl>>

DoneStutter ==
    /\ open_pc = "done"
    /\ ws_hold_pc = "done"
    /\ ws_req_status \in {"approved", "denied", "failed"}
    /\ dl_state = "expired_dropped"
    /\ UNCHANGED vars

Next ==
    \/ SessionOpen_CheckActive
    \/ SessionOpen_Insert
    \/ Client_Disable
    \/ Client_Enable
    \/ WsHold_Enqueue
    \/ WsHold_AttachFields
    \/ WsDecide_Deny
    \/ WsDecide_Approve
    \/ Dl_ExpireTime
    \/ Dl_RedeemLate
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------
\* 1. After disable_client completes, a racing _session_open must not leave an
\*    open session in _sess (which would become usable again upon enable_client!).
NoZombieSessionAfterDisable ==
    ~zombie_sess_after_disable

\* 2. Whenever a human denies a held WS message, its message type MUST be added
\*    to s.denied_types (never silently skipped due to unattached req.ws_session).
WsDeniedTypeAlwaysRecorded ==
    (ws_req_status = "denied") => ws_denied_type_recorded

\* 3. A human approving a visible pending WS held message must never fail due to
\*    unattached req.ws_frame / req.ws_session.
WsApprovedHasFields ==
    ~ws_send_failed_missing_fields

\* 4. When redeem() drops an expired download ticket, any thread blocked in
\*    wait_outcome() must be notified (not stranded until full poll timeout).
DownloadWaiterWokenOnLateRedeem ==
    (dl_state = "expired_dropped") => (dl_waiter = "woken")

=============================================================================
