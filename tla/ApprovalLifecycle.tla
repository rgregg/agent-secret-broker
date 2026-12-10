------------------------- MODULE ApprovalLifecycle -------------------------
(***************************************************************************)
(* Formal TLA+ model of the Broker request approval, presence-hold         *)
(* notification release, expiry, client revocation, and one-time delivery  *)
(* state machine (commit db189b2f4f75a66581b9a3427bc479964d89207d).        *)
(*                                                                         *)
(* Code traceability:                                                      *)
(*   - Request creation & presence hold:                                   *)
(*       Broker.create         (broker.py:2243-2270)                       *)
(*       Broker._push / _hold  (broker.py:3713-3780, 3874-3886)            *)
(*   - Human decision & rule creation:                                     *)
(*       Broker.decide_via     (broker.py:4521-4750)                       *)
(*         * Lock claim: req.status "pending" -> "deciding" (:4696)        *)
(*         * Rule creation (_always_create / _grant_create): (:4733-4743)  *)
(*         * _resolved(req, "approved"): (:4744)                           *)
(*         * Spawn _release_and_finish: (:4749)                            *)
(*   - Background release & finish:                                        *)
(*       Broker._release_and_finish (broker.py:5110-5170)                  *)
(*       Broker._release / _store / _credential_store / _plan_activate     *)
(*         (broker.py:5208-5386, 5406-5453; planflow.py:226-245)           *)
(*       Broker._finish        (broker.py:4045-4078)                       *)
(*         * Accepts status \in {"pending", "deciding", "running"} (:4047) *)
(*         * Wipes req.spec["value"]=None / pop("secret") (:4050-4052)     *)
(*         * Calls plans.settle(plan_id, status) if status != approved     *)
(*   - Presence tick & held notification release:                          *)
(*       Broker.presence_tick  (broker.py:3901-3925)                       *)
(*       Broker._release_held  (broker.py:3934-3962)                       *)
(*         * Checks req.status off-lock (:3914-3916)                       *)
(*         * Pops _held, appends leaves to _sent_to (:3935-3940)           *)
(*         * Calls notify_mod.send_to off-lock (:3944)                     *)
(*         * On exception with not before: calls _finish("failed") (:3948) *)
(*         * On success: checks status \notin {"pending","deciding"} (:3954*)
(*   - Expiry & client revocation:                                         *)
(*       Broker._expire_locked (broker.py:4017-4035)                       *)
(*       ClientsMixin.revoke_client / _deny_client_pending / _purge_rules  *)
(*         (clients.py:905-964)                                            *)
(*   - One-time result delivery:                                           *)
(*       Broker.take_result    (broker.py:5831-5857)                       *)
(***************************************************************************)

EXTENDS Naturals

CONSTANTS
    MODE,       \* "http" | "store" | "plan"
    FIX_MODEL   \* FALSE = actual code; TRUE = modeled fix

VARIABLES
    req_status,           \* "pending" | "deciding" | "approved" | "released" | "denied" | "expired" | "failed"
    spec_secret_present,  \* TRUE while req.spec["value"] / req.spec["secret"] is intact
    plan_state,           \* "none" | "pending" | "active" | "failed" | "denied" | "expired"
    held_in_map,          \* TRUE while req.id is in self._held
    pres_pc,              \* "idle" | "popped_sending" | "done"
    decide_pc,            \* "idle" | "claimed_post" | "done"
    release_pc,           \* "idle" | "started" | "reading_spec" | "executed" | "done"
    client_active,        \* TRUE | FALSE
    client_purged,        \* TRUE once _purge_client_rules has run
    grant_created,        \* TRUE if _grant_create / _always_create added a grant
    grant_leaked_post_purge, \* TRUE if grant was created AFTER client_purged
    executed_count,       \* 0..2: how many times side-effecting release ran
    delivered_count,      \* 0..2: how many times secret/result was handed out
    notif_sent_leaves,    \* TRUE once send_to(leaves) succeeded
    notif_resolved_leaves \* TRUE once leaves received resolved() AFTER send_to succeeded

vars == <<req_status, spec_secret_present, plan_state, held_in_map, pres_pc,
          decide_pc, release_pc, client_active, client_purged, grant_created,
          grant_leaked_post_purge, executed_count, delivered_count,
          notif_sent_leaves, notif_resolved_leaves>>

Init ==
    /\ req_status = "pending"
    /\ spec_secret_present = (MODE = "store")
    /\ plan_state = IF MODE = "plan" THEN "pending" ELSE "none"
    /\ held_in_map = TRUE          \* All transports held by presence (before == [])
    /\ pres_pc = "idle"
    /\ decide_pc = "idle"
    /\ release_pc = "idle"
    /\ client_active = TRUE
    /\ client_purged = FALSE
    /\ grant_created = FALSE
    /\ grant_leaked_post_purge = FALSE
    /\ executed_count = 0
    /\ delivered_count = 0
    /\ notif_sent_leaves = FALSE
    /\ notif_resolved_leaves = FALSE

\* ---------------------------------------------------------------------------
\* Human Approval: decide_via (broker.py:4565-4750)
\* Step 1 (under self._lock): claim pending -> deciding if client_active
\* ---------------------------------------------------------------------------
DecideApprove_Claim ==
    /\ decide_pc = "idle"
    /\ req_status = "pending"
    /\ client_active = TRUE
    /\ req_status' = "deciding"
    /\ decide_pc' = "claimed_post"
    /\ UNCHANGED <<spec_secret_present, plan_state, held_in_map, pres_pc,
                   release_pc, client_active, client_purged, grant_created,
                   grant_leaked_post_purge, executed_count, delivered_count,
                   notif_sent_leaves, notif_resolved_leaves>>

\* Step 2 (outside self._lock, broker.py:4732-4749):
\*   - Creates Always / timed grant (in actual code, does NOT re-check client_active!)
\*   - Calls _resolved(req, "approved") -> _drop_held(req, "approved")
\*   - Spawns _release_and_finish(req, who)
DecideApprove_PostClaim ==
    /\ decide_pc = "claimed_post"
    /\ decide_pc' = "done"
    /\ held_in_map' = FALSE               \* _drop_held pops self._held if still there
    /\ notif_resolved_leaves' = IF notif_sent_leaves THEN TRUE ELSE notif_resolved_leaves
    /\ release_pc' = "started"            \* spawns _release_and_finish thread
    /\ IF MODE = "http" THEN
           IF FIX_MODEL THEN
               \* Fix: re-check clients.is_active(cid) under grant/cfg lock before creating grant
               /\ grant_created' = IF client_active THEN TRUE ELSE grant_created
               /\ grant_leaked_post_purge' = grant_leaked_post_purge
           ELSE
               /\ grant_created' = TRUE
               /\ grant_leaked_post_purge' = IF client_purged THEN TRUE ELSE grant_leaked_post_purge
       ELSE
           UNCHANGED <<grant_created, grant_leaked_post_purge>>
    /\ UNCHANGED <<req_status, spec_secret_present, plan_state, pres_pc,
                   client_active, client_purged, executed_count, delivered_count,
                   notif_sent_leaves>>

\* Human Deny: decide_via (broker.py:4565-4731)
DecideDeny ==
    /\ decide_pc = "idle"
    /\ req_status = "pending"
    /\ req_status' = "denied"
    /\ spec_secret_present' = FALSE
    /\ plan_state' = IF MODE = "plan" /\ plan_state = "pending" THEN "denied" ELSE plan_state
    /\ held_in_map' = FALSE
    /\ decide_pc' = "done"
    /\ UNCHANGED <<pres_pc, release_pc, client_active, client_purged, grant_created,
                   grant_leaked_post_purge, executed_count, delivered_count,
                   notif_sent_leaves, notif_resolved_leaves>>

\* ---------------------------------------------------------------------------
\* Background release: _release_and_finish (broker.py:5110-5170)
\* ---------------------------------------------------------------------------
Release_StartRead ==
    /\ release_pc = "started"
    /\ IF ~client_active THEN
           \* _release (:5407) / _plan_activate (:237) checks clients.is_active -> fails cleanly
           /\ release_pc' = "done"
           /\ IF req_status \in {"pending", "deciding"} THEN
                  /\ req_status' = "failed"
                  /\ spec_secret_present' = FALSE
                  /\ plan_state' = IF MODE = "plan" /\ plan_state = "pending" THEN "failed" ELSE plan_state
              ELSE
                  UNCHANGED <<req_status, spec_secret_present, plan_state>>
           /\ UNCHANGED executed_count
       ELSE
           /\ release_pc' = "reading_spec"
           /\ UNCHANGED <<req_status, spec_secret_present, plan_state, executed_count>>
    /\ UNCHANGED <<held_in_map, pres_pc, decide_pc, client_active, client_purged,
                   grant_created, grant_leaked_post_purge, delivered_count,
                   notif_sent_leaves, notif_resolved_leaves>>

Release_Execute ==
    /\ release_pc = "reading_spec"
    /\ IF MODE = "plan" /\ plan_state # "pending" THEN
           \* Plan already settled (e.g. expired or failed) -> _plan_activate fails
           /\ release_pc' = "done"
           /\ IF req_status \in {"pending", "deciding"} THEN
                  req_status' = "failed"
              ELSE
                  UNCHANGED req_status
           /\ UNCHANGED <<plan_state, executed_count>>
       ELSE
           /\ release_pc' = "executed"
           /\ executed_count' = executed_count + 1
           /\ plan_state' = IF MODE = "plan" THEN "active" ELSE plan_state
           /\ UNCHANGED req_status
    /\ UNCHANGED <<spec_secret_present, held_in_map, pres_pc, decide_pc,
                   client_active, client_purged, grant_created, grant_leaked_post_purge,
                   delivered_count, notif_sent_leaves, notif_resolved_leaves>>

Release_Finish ==
    /\ release_pc = "executed"
    /\ release_pc' = "done"
    /\ IF req_status \in {"pending", "deciding"} THEN
           /\ req_status' = "approved"
           /\ spec_secret_present' = FALSE
       ELSE
           \* _finish returns False because req_status was ALREADY overwritten (e.g. "failed")!
           UNCHANGED <<req_status, spec_secret_present>>
    /\ UNCHANGED <<plan_state, held_in_map, pres_pc, decide_pc, client_active,
                   client_purged, grant_created, grant_leaked_post_purge,
                   executed_count, delivered_count, notif_sent_leaves, notif_resolved_leaves>>

\* ---------------------------------------------------------------------------
\* Presence tick & held notification release (broker.py:3901-3962)
\* ---------------------------------------------------------------------------
Presence_PopHeld ==
    /\ pres_pc = "idle"
    /\ held_in_map = TRUE
    /\ req_status = "pending"             \* broker.py:3914-3916 (checked off-lock)
    /\ held_in_map' = FALSE               \* broker.py:3936 (pops self._held under _held_lock)
    /\ pres_pc' = "popped_sending"
    /\ UNCHANGED <<req_status, spec_secret_present, plan_state, decide_pc, release_pc,
                   client_active, client_purged, grant_created, grant_leaked_post_purge,
                   executed_count, delivered_count, notif_sent_leaves, notif_resolved_leaves>>

\* _release_held send_to(leaves) SUCCEEDS (broker.py:3944, 3953-3961)
Presence_ReleaseSucceed ==
    /\ pres_pc = "popped_sending"
    /\ pres_pc' = "done"
    /\ notif_sent_leaves' = TRUE
    /\ IF FIX_MODEL THEN
           \* Fix: resolve leaves whenever status != "pending" (including "deciding"!)
           notif_resolved_leaves' = (req_status # "pending")
       ELSE
           \* Actual code (broker.py:3954): `if req.status not in ("pending", "deciding"):`
           \* If req.status == "deciding", leaves are NEVER resolved (and _finish("approved")
           \* at broker.py:4073 also skips _resolved)!
           notif_resolved_leaves' = (req_status \notin {"pending", "deciding"})
    /\ UNCHANGED <<req_status, spec_secret_present, plan_state, held_in_map, decide_pc,
                   release_pc, client_active, client_purged, grant_created,
                   grant_leaked_post_purge, executed_count, delivered_count>>

\* _release_held send_to(leaves) FAILS with not before (broker.py:3945-3948)
Presence_ReleaseFail ==
    /\ pres_pc = "popped_sending"
    /\ pres_pc' = "done"
    /\ IF FIX_MODEL THEN
           \* Fix: claim via _fail_notify (only if req.status == "pending" under _lock!)
           IF req_status = "pending" THEN
               /\ req_status' = "failed"
               /\ spec_secret_present' = FALSE
               /\ plan_state' = IF MODE = "plan" /\ plan_state = "pending" THEN "failed" ELSE plan_state
           ELSE
               UNCHANGED <<req_status, spec_secret_present, plan_state>>
       ELSE
           \* Actual code (broker.py:3948 -> 4047): calls _finish(req, "failed") directly!
           \* _finish accepts req.status \in {"pending", "deciding", "running"}!
           IF req_status \in {"pending", "deciding"} THEN
               /\ req_status' = "failed"
               /\ spec_secret_present' = FALSE
               /\ plan_state' = IF MODE = "plan" /\ plan_state = "pending" THEN "failed" ELSE plan_state
           ELSE
               UNCHANGED <<req_status, spec_secret_present, plan_state>>
    /\ UNCHANGED <<held_in_map, decide_pc, release_pc, client_active, client_purged,
                   grant_created, grant_leaked_post_purge, executed_count, delivered_count,
                   notif_sent_leaves, notif_resolved_leaves>>

\* ---------------------------------------------------------------------------
\* Expiry: _expire_locked (broker.py:4017-4035)
\* ---------------------------------------------------------------------------
ExpireLocked ==
    /\ req_status = "pending"
    /\ req_status' = "expired"
    /\ spec_secret_present' = FALSE
    /\ plan_state' = IF MODE = "plan" /\ plan_state = "pending" THEN "expired" ELSE plan_state
    /\ held_in_map' = FALSE
    /\ UNCHANGED <<pres_pc, decide_pc, release_pc, client_active, client_purged,
                   grant_created, grant_leaked_post_purge, executed_count, delivered_count,
                   notif_sent_leaves, notif_resolved_leaves>>

\* PlanStore.sweep expiring a pending plan independently of Broker._expire_locked
\* (plans.py:1175, 1576) while req.status is already "deciding"
PlanSweepExpire ==
    /\ MODE = "plan"
    /\ ~FIX_MODEL
    /\ plan_state = "pending"
    /\ req_status = "deciding"
    /\ plan_state' = "expired"
    /\ UNCHANGED <<req_status, spec_secret_present, held_in_map, pres_pc, decide_pc,
                   release_pc, client_active, client_purged, grant_created,
                   grant_leaked_post_purge, executed_count, delivered_count,
                   notif_sent_leaves, notif_resolved_leaves>>

\* ---------------------------------------------------------------------------
\* Client Revocation (clients.py:905-938)
\* ---------------------------------------------------------------------------
RevokeClient_Mark ==
    /\ client_active = TRUE
    /\ client_active' = FALSE
    /\ UNCHANGED <<req_status, spec_secret_present, plan_state, held_in_map, pres_pc,
                   decide_pc, release_pc, client_purged, grant_created,
                   grant_leaked_post_purge, executed_count, delivered_count,
                   notif_sent_leaves, notif_resolved_leaves>>

RevokeClient_Sweep ==
    /\ client_active = FALSE
    /\ client_purged = FALSE
    /\ client_purged' = TRUE
    /\ grant_created' = FALSE   \* _purge_client_rules removes existing grants
    /\ IF req_status = "pending" THEN
           /\ req_status' = "denied"
           /\ spec_secret_present' = FALSE
           /\ held_in_map' = FALSE
           /\ plan_state' = IF MODE = "plan" /\ plan_state = "pending" THEN "denied" ELSE plan_state
       ELSE
           /\ UNCHANGED <<req_status, spec_secret_present, held_in_map>>
           /\ plan_state' = IF MODE = "plan" /\ plan_state = "pending" THEN "denied" ELSE plan_state
    /\ UNCHANGED <<pres_pc, decide_pc, release_pc, client_active,
                   grant_leaked_post_purge, executed_count, delivered_count,
                   notif_sent_leaves, notif_resolved_leaves>>

\* ---------------------------------------------------------------------------
\* Agent takes result once: take_result (broker.py:5831-5847)
\* ---------------------------------------------------------------------------
TakeResult ==
    /\ req_status = "approved"
    /\ req_status' = "released"
    /\ delivered_count' = delivered_count + 1
    /\ UNCHANGED <<spec_secret_present, plan_state, held_in_map, pres_pc, decide_pc,
                   release_pc, client_active, client_purged, grant_created,
                   grant_leaked_post_purge, executed_count, notif_sent_leaves,
                   notif_resolved_leaves>>

DoneStutter ==
    /\ req_status \in {"released", "denied", "expired", "failed"}
    /\ decide_pc \in {"idle", "done"}
    /\ release_pc \in {"idle", "done"}
    /\ pres_pc \in {"idle", "done"}
    /\ UNCHANGED vars

Next ==
    \/ DecideApprove_Claim
    \/ DecideApprove_PostClaim
    \/ DecideDeny
    \/ Release_StartRead
    \/ Release_Execute
    \/ Release_Finish
    \/ Presence_PopHeld
    \/ Presence_ReleaseSucceed
    \/ Presence_ReleaseFail
    \/ ExpireLocked
    \/ PlanSweepExpire
    \/ RevokeClient_Mark
    \/ RevokeClient_Sweep
    \/ TakeResult
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* Liveness under weak fairness: every request eventually reaches a terminal state
FairSpec ==
    Spec
    /\ WF_vars(DecideApprove_PostClaim)
    /\ WF_vars(Release_StartRead)
    /\ WF_vars(Release_Execute)
    /\ WF_vars(Release_Finish)
    /\ WF_vars(Presence_ReleaseSucceed)
    /\ WF_vars(Presence_ReleaseFail)
    /\ WF_vars(ExpireLocked)
    /\ WF_vars(RevokeClient_Sweep)

EventuallyTerminates ==
    <>(req_status \in {"approved", "released", "denied", "expired", "failed"})

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------
NoDoubleExecution == executed_count <= 1
NoDoubleDelivery == delivered_count <= 1

\* An approved side-effecting release must NEVER have its request status
\* overwritten as "failed" (e.g. by _release_held calling _finish("failed")).
NoSideEffectWhenFailed ==
    (req_status = "failed" /\ release_pc = "done") => executed_count = 0

\* For store/credential mode, _finish must NEVER wipe spec["value"]/spec["secret"]
\* while _release_and_finish is still reading it!
NoSpecWipedMidRelease ==
    (MODE = "store" /\ release_pc = "reading_spec") => spec_secret_present

\* For plan mode, the plan must NEVER be activated while its request card is marked failed!
NoPlanSplitBrain ==
    ~(plan_state = "active" /\ req_status = "failed")

\* After _purge_client_rules runs for a revoked client, no grant may be created
\* by a racing decide_via for that revoked client!
NoGrantAfterClientPurge ==
    ~grant_leaked_post_purge

\* If held notification leaves were sent AND the request was already approved
\* (and finished), those leaves must eventually have resolved() called on them.
NoOrphanedLiveNotification ==
    (req_status \in {"approved", "released"} /\ pres_pc = "done" /\ notif_sent_leaves)
        => notif_resolved_leaves

=============================================================================
