-------------------------- MODULE PlanStateMachine --------------------------
(***************************************************************************)
(* Formal TLA+ model of PlanStore + PlansMixin + Download Ticket hand-off  *)
(* in secret_broker/plans.py, secret_broker/planflow.py, and               *)
(* secret_broker/downloads.py                                              *)
(* (commit db189b2f4f75a66581b9a3427bc479964d89207d).                      *)
(*                                                                         *)
(* Models 2 concurrent agent workers executing normal and download plan    *)
(* calls against a 1-rule plan (MAX_USES = 2, MAX_INFLIGHT = 1), plus      *)
(* concurrent human revoke, agent close, deadline expiry, and sweeper.     *)
(*                                                                         *)
(* Code traceability:                                                      *)
(*   - PlanStore.try_use        (plans.py:1358-1433)                       *)
(*   - Match.refund             (plans.py:1111-1114, 1337-1350)            *)
(*   - Match.hand_off           (plans.py:1104-1109, 1434-1436)            *)
(*   - Match.release            (plans.py:1101-1102, 1438-1449)            *)
(*   - PlanStore._maybe_exhaust (plans.py:1451-1457)                       *)
(*   - PlanStore.revoke / close (plans.py:1515-1548)                       *)
(*   - PlanStore.sweep          (plans.py:1568-1586)                       *)
(*   - PlansMixin._plan_call_inner / _plan_release / _plan_download        *)
(*     (planflow.py:291-408)                                               *)
(*   - Broker.serve_download / _relay_download / _download_abandoned       *)
(*     (broker.py:5510-5696)                                               *)
(*   - Broker.decide_via vs PlanStore.approve / PlanStore.sweep            *)
(*     (broker.py:4696; planflow.py:226-245; plans.py:1175, 1270-1299)     *)
(***************************************************************************)

EXTENDS Naturals, FiniteSets

CONSTANTS
    MAX_USES,       \* e.g. 2
    MAX_INFLIGHT,   \* e.g. 1
    FIX_PENDING_EXP \* FALSE = actual code (PlanStore expires pending plan during deciding);
                    \* TRUE  = modeled fix (pending_until frozen/extended on claim)

Workers == {"w1", "w2"}

VARIABLES
    \* Plan approval phase (card vs PlanStore state)
    req_status,     \* "pending" | "deciding" | "approved" | "failed"
    p_state,        \* "pending" | "active" | "exhausted" | "revoked" | "closed" | "ended" | "expired"
    p_stop_req,     \* Plan.stop_requested
    p_uses,         \* Plan.uses_by_rule[0] (and uses_total)
    p_inflight,     \* Plan.inflight
    deadline_hit,   \* TRUE once clock >= expires_at
    pending_exp_hit,\* TRUE once clock >= pending_until
    \* Per-worker state for plan execution / download
    w_pc,           \* "idle" | "reserved_http" | "sent_http" | "reserved_dl" | "dl_issued" | "dl_running" | "done"
    w_refunded,     \* ticket.refunded
    w_released,     \* ticket.done
    w_handed_off,   \* match.handed_off
    w_sent_count,   \* count of upstream calls actually sent by w
    w_resp_given,   \* TRUE if response was delivered to agent after revoke/close/deadline
    approve_failed_after_claim \* witness for pending-expiry race after decide_via claimed

vars == <<req_status, p_state, p_stop_req, p_uses, p_inflight, deadline_hit,
          pending_exp_hit, w_pc, w_refunded, w_released, w_handed_off,
          w_sent_count, w_resp_given, approve_failed_after_claim>>

Init ==
    /\ req_status = "pending"
    /\ p_state = "pending"
    /\ p_stop_req = FALSE
    /\ p_uses = 0
    /\ p_inflight = 0
    /\ deadline_hit = FALSE
    /\ pending_exp_hit = FALSE
    /\ w_pc = [w \in Workers |-> "idle"]
    /\ w_refunded = [w \in Workers |-> FALSE]
    /\ w_released = [w \in Workers |-> FALSE]
    /\ w_handed_off = [w \in Workers |-> FALSE]
    /\ w_sent_count = [w \in Workers |-> 0]
    /\ w_resp_given = [w \in Workers |-> FALSE]
    /\ approve_failed_after_claim = FALSE

\* Helper: PlanStore._maybe_exhaust_locked (plans.py:1451-1457)
NextStateAfterRelease(st, inf, uses) ==
    IF st = "active" /\ inf = 0 /\ uses >= MAX_USES THEN "exhausted" ELSE st

\* ---------------------------------------------------------------------------
\* Phase 1: Plan approval (decide_via -> _plan_activate vs PlanStore.sweep)
\* ---------------------------------------------------------------------------
Human_ClaimApprove ==
    /\ req_status = "pending"
    /\ p_state = "pending"
    /\ ~pending_exp_hit
    /\ req_status' = "deciding"
    /\ UNCHANGED <<p_state, p_stop_req, p_uses, p_inflight, deadline_hit,
                   pending_exp_hit, w_pc, w_refunded, w_released, w_handed_off,
                   w_sent_count, w_resp_given, approve_failed_after_claim>>

Clock_PendingExpires ==
    /\ p_state = "pending"
    /\ ~pending_exp_hit
    /\ pending_exp_hit' = TRUE
    /\ UNCHANGED <<req_status, p_state, p_stop_req, p_uses, p_inflight, deadline_hit,
                   w_pc, w_refunded, w_released, w_handed_off,
                   w_sent_count, w_resp_given, approve_failed_after_claim>>

\* PlanStore.sweep / _tick_locked (plans.py:1175): expires p_state="pending" even if req_status="deciding"!
Sweeper_ExpirePendingPlan ==
    /\ p_state = "pending"
    /\ pending_exp_hit
    /\ ~(FIX_PENDING_EXP /\ req_status = "deciding")
    /\ p_state' = "expired"
    /\ req_status' = IF req_status = "pending" THEN "expired" ELSE req_status
    /\ UNCHANGED <<p_stop_req, p_uses, p_inflight, deadline_hit,
                   pending_exp_hit, w_pc, w_refunded, w_released, w_handed_off,
                   w_sent_count, w_resp_given, approve_failed_after_claim>>

\* _plan_activate -> PlanStore.approve (planflow.py:239, plans.py:1270-1299)
Activate_Plan ==
    /\ req_status = "deciding"
    /\ IF p_state = "pending" /\ (~pending_exp_hit \/ FIX_PENDING_EXP) THEN
           /\ p_state' = "active"
           /\ req_status' = "approved"
           /\ UNCHANGED approve_failed_after_claim
       ELSE
           \* Plan expired in PlanStore between decide_via claim (200) and _plan_activate!
           /\ p_state' = IF p_state = "pending" THEN "expired" ELSE p_state
           /\ req_status' = "failed"
           /\ approve_failed_after_claim' = TRUE
    /\ UNCHANGED <<p_stop_req, p_uses, p_inflight, deadline_hit, pending_exp_hit,
                   w_pc, w_refunded, w_released, w_handed_off, w_sent_count, w_resp_given>>

\* ---------------------------------------------------------------------------
\* Phase 2: Active plan lifecycle (try_use, execute, download, revoke, close, deadline)
\* ---------------------------------------------------------------------------
Clock_PlanDeadline ==
    /\ p_state = "active"
    /\ ~deadline_hit
    /\ deadline_hit' = TRUE
    /\ p_state' = "ended"      \* _tick_locked transitions active -> ended on deadline
    /\ UNCHANGED <<req_status, p_stop_req, p_uses, p_inflight, pending_exp_hit,
                   w_pc, w_refunded, w_released, w_handed_off,
                   w_sent_count, w_resp_given, approve_failed_after_claim>>

Human_RevokePlan ==
    /\ p_state \in {"active", "ended", "exhausted"}
    /\ p_stop_req' = TRUE
    /\ p_state' = IF p_state = "active" THEN "revoked" ELSE p_state
    /\ UNCHANGED <<req_status, p_uses, p_inflight, deadline_hit, pending_exp_hit,
                   w_pc, w_refunded, w_released, w_handed_off,
                   w_sent_count, w_resp_given, approve_failed_after_claim>>

Agent_ClosePlan ==
    /\ p_state \in {"active", "ended", "exhausted"}
    /\ p_stop_req' = TRUE
    /\ p_state' = IF p_state = "active" THEN "closed" ELSE p_state
    /\ UNCHANGED <<req_status, p_uses, p_inflight, deadline_hit, pending_exp_hit,
                   w_pc, w_refunded, w_released, w_handed_off,
                   w_sent_count, w_resp_given, approve_failed_after_claim>>

\* Worker w reserves a use via PlanStore.try_use (plans.py:1370-1432) for HTTP or Download
Worker_TryUse(w, kind) ==
    /\ w_pc[w] = "idle"
    /\ p_state = "active"
    /\ ~deadline_hit
    /\ p_inflight < MAX_INFLIGHT
    /\ p_uses < MAX_USES
    /\ p_uses' = p_uses + 1
    /\ p_inflight' = p_inflight + 1
    /\ w_pc' = [w_pc EXCEPT ![w] = IF kind = "http" THEN "reserved_http" ELSE "reserved_dl"]
    /\ UNCHANGED <<req_status, p_state, p_stop_req, deadline_hit, pending_exp_hit,
                   w_refunded, w_released, w_handed_off, w_sent_count, w_resp_given,
                   approve_failed_after_claim>>

\* Normal HTTP call: pre-send liveness check (planflow.py:370-373) -> send or refund+release
Worker_HttpPreSendCheck(w) ==
    /\ w_pc[w] = "reserved_http"
    /\ IF p_state = "active" /\ ~deadline_hit THEN
           /\ w_pc' = [w_pc EXCEPT ![w] = "sent_http"]
           /\ w_sent_count' = [w_sent_count EXCEPT ![w] = @ + 1]
           /\ UNCHANGED <<p_state, p_uses, p_inflight, w_refunded, w_released>>
       ELSE
           \* Pre-send abort: m.refund() then finally m.release()
           /\ LET newUses == IF ~w_refunded[w] /\ p_uses > 0 THEN p_uses - 1 ELSE p_uses
                  newInf  == IF ~w_released[w] /\ p_inflight > 0 THEN p_inflight - 1 ELSE p_inflight
              IN /\ p_uses' = newUses
                 /\ p_inflight' = newInf
                 /\ p_state' = NextStateAfterRelease(p_state, newInf, newUses)
                 /\ w_refunded' = [w_refunded EXCEPT ![w] = TRUE]
                 /\ w_released' = [w_released EXCEPT ![w] = TRUE]
                 /\ w_pc' = [w_pc EXCEPT ![w] = "done"]
                 /\ UNCHANGED w_sent_count
    /\ UNCHANGED <<req_status, p_stop_req, deadline_hit, pending_exp_hit,
                   w_handed_off, w_resp_given, approve_failed_after_claim>>

\* Normal HTTP call: post-response liveness check (planflow.py:391) -> deliver or discard + release
Worker_HttpFinish(w) ==
    /\ w_pc[w] = "sent_http"
    /\ LET aliveNow == (p_state = "active" /\ ~deadline_hit)
           newInf   == IF ~w_released[w] /\ p_inflight > 0 THEN p_inflight - 1 ELSE p_inflight
       IN /\ w_resp_given' = [w_resp_given EXCEPT ![w] = aliveNow]
          /\ p_inflight' = newInf
          /\ p_state' = NextStateAfterRelease(p_state, newInf, p_uses)
          /\ w_released' = [w_released EXCEPT ![w] = TRUE]
          /\ w_pc' = [w_pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<req_status, p_stop_req, p_uses, deadline_hit, pending_exp_hit,
                   w_refunded, w_handed_off, w_sent_count, approve_failed_after_claim>>

\* Download call: _plan_download (planflow.py:396-408) -> issue ticket + hand_off OR refund+release
Worker_DlIssue(w) ==
    /\ w_pc[w] = "reserved_dl"
    /\ IF p_state = "active" /\ ~deadline_hit THEN
           /\ w_handed_off' = [w_handed_off EXCEPT ![w] = TRUE]
           /\ w_pc' = [w_pc EXCEPT ![w] = "dl_issued"]
           /\ UNCHANGED <<p_state, p_uses, p_inflight, w_refunded, w_released>>
       ELSE
           /\ LET newUses == IF ~w_refunded[w] /\ p_uses > 0 THEN p_uses - 1 ELSE p_uses
                  newInf  == IF ~w_released[w] /\ p_inflight > 0 THEN p_inflight - 1 ELSE p_inflight
              IN /\ p_uses' = newUses
                 /\ p_inflight' = newInf
                 /\ p_state' = NextStateAfterRelease(p_state, newInf, newUses)
                 /\ w_refunded' = [w_refunded EXCEPT ![w] = TRUE]
                 /\ w_released' = [w_released EXCEPT ![w] = TRUE]
                 /\ w_pc' = [w_pc EXCEPT ![w] = "done"]
                 /\ UNCHANGED w_handed_off
    /\ UNCHANGED <<req_status, p_stop_req, deadline_hit, pending_exp_hit,
                   w_sent_count, w_resp_given, approve_failed_after_claim>>

\* Download ticket abandoned (unredeemed, expired/swept): _download_abandoned (broker.py:5510-5516)
Worker_DlAbandon(w) ==
    /\ w_pc[w] = "dl_issued"
    /\ LET newUses == IF ~w_refunded[w] /\ p_uses > 0 THEN p_uses - 1 ELSE p_uses
           newInf  == IF ~w_released[w] /\ p_inflight > 0 THEN p_inflight - 1 ELSE p_inflight
       IN /\ p_uses' = newUses
          /\ p_inflight' = newInf
          /\ p_state' = NextStateAfterRelease(p_state, newInf, newUses)
          /\ w_refunded' = [w_refunded EXCEPT ![w] = TRUE]
          /\ w_released' = [w_released EXCEPT ![w] = TRUE]
          /\ w_pc' = [w_pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<req_status, p_stop_req, deadline_hit, pending_exp_hit,
                   w_handed_off, w_sent_count, w_resp_given, approve_failed_after_claim>>

\* Download ticket redeemed & relay runs (_relay_download, broker.py:5600-5696)
Worker_DlRedeemAndRelay(w) ==
    /\ w_pc[w] = "dl_issued"
    /\ IF p_state = "active" /\ ~deadline_hit THEN
           /\ w_sent_count' = [w_sent_count EXCEPT ![w] = @ + 1]
           /\ w_pc' = [w_pc EXCEPT ![w] = "dl_running"]
           /\ UNCHANGED <<p_state, p_uses, p_inflight, w_refunded, w_released>>
       ELSE
           \* Pre-send refusal in _relay_download: finally refunds & releases!
           /\ LET newUses == IF ~w_refunded[w] /\ p_uses > 0 THEN p_uses - 1 ELSE p_uses
                  newInf  == IF ~w_released[w] /\ p_inflight > 0 THEN p_inflight - 1 ELSE p_inflight
              IN /\ p_uses' = newUses
                 /\ p_inflight' = newInf
                 /\ p_state' = NextStateAfterRelease(p_state, newInf, newUses)
                 /\ w_refunded' = [w_refunded EXCEPT ![w] = TRUE]
                 /\ w_released' = [w_released EXCEPT ![w] = TRUE]
                 /\ w_pc' = [w_pc EXCEPT ![w] = "done"]
                 /\ UNCHANGED w_sent_count
    /\ UNCHANGED <<req_status, p_stop_req, deadline_hit, pending_exp_hit,
                   w_handed_off, w_resp_given, approve_failed_after_claim>>

\* Download relay finishes (post-headers check + streaming alive() check + finally m.release())
Worker_DlFinish(w) ==
    /\ w_pc[w] = "dl_running"
    /\ LET stoppedNow == (p_state \in {"revoked", "closed"} \/ p_stop_req)
           newInf     == IF ~w_released[w] /\ p_inflight > 0 THEN p_inflight - 1 ELSE p_inflight
       IN /\ w_resp_given' = [w_resp_given EXCEPT ![w] = ~stoppedNow]
          /\ p_inflight' = newInf
          /\ p_state' = NextStateAfterRelease(p_state, newInf, p_uses)
          /\ w_released' = [w_released EXCEPT ![w] = TRUE]
          /\ w_pc' = [w_pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<req_status, p_stop_req, p_uses, deadline_hit, pending_exp_hit,
                   w_refunded, w_handed_off, w_sent_count, approve_failed_after_claim>>

DoneStutter ==
    /\ req_status \in {"approved", "failed", "expired"}
    /\ p_state \in {"exhausted", "revoked", "closed", "ended", "expired"}
    /\ \A w \in Workers : w_pc[w] \in {"idle", "done"}
    /\ UNCHANGED vars

Next ==
    \/ Human_ClaimApprove
    \/ Clock_PendingExpires
    \/ Sweeper_ExpirePendingPlan
    \/ Activate_Plan
    \/ Clock_PlanDeadline
    \/ Human_RevokePlan
    \/ Agent_ClosePlan
    \/ \E w \in Workers :
         \/ Worker_TryUse(w, "http")
         \/ Worker_TryUse(w, "dl")
         \/ Worker_HttpPreSendCheck(w)
         \/ Worker_HttpFinish(w)
         \/ Worker_DlIssue(w)
         \/ Worker_DlAbandon(w)
         \/ Worker_DlRedeemAndRelay(w)
         \/ Worker_DlFinish(w)
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------
ActiveHolders == {w \in Workers : w_pc[w] \in {"reserved_http", "sent_http", "reserved_dl", "dl_issued", "dl_running"}}

\* Core PlanStore invariants (we expect these to HOLD - verified safe!)
UsesNeverExceedMax == p_uses <= MAX_USES
SentNeverExceedsMax == (w_sent_count["w1"] + w_sent_count["w2"]) <= MAX_USES
InflightNeverExceedsMax == p_inflight <= MAX_INFLIGHT
InflightMatchesActiveHolders == p_inflight = Cardinality(ActiveHolders)
ExhaustedOnlyWhenDrained == (p_state = "exhausted") => (p_inflight = 0 /\ p_uses = MAX_USES)
NoLeakedSlotWhenDone == (\A w \in Workers : w_pc[w] \in {"idle", "done"}) => p_inflight = 0

\* Pending-expiry race invariant (VIOLATED when FIX_PENDING_EXP = FALSE!)
NoApproveFailureAfterHumanClaim == ~approve_failed_after_claim

=============================================================================
