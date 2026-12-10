-------------------------- MODULE BrokerLockOrder --------------------------
(***************************************************************************)
(* Formal TLA+ model of global lock acquisition ordering in                *)
(* agent-secret-broker (commit db189b2f4f75a66581b9a3427bc479964d89207d).  *)
(*                                                                         *)
(* All modeled locks are Python non-reentrant threading.Lock() instances:  *)
(*   - "cfg"  : Broker._cfg_lock         (secret_broker/broker.py:280)     *)
(*   - "req"  : Broker._lock             (secret_broker/broker.py:347)     *)
(*   - "sess" : SessionsMixin._sess_lock (secret_broker/sessions.py:1089)  *)
(*   - "plan" : PlanStore._lock          (secret_broker/plans.py:1155)     *)
(*   - "dl"   : Tickets._lock            (secret_broker/downloads.py:79)   *)
(*   - "held" : Broker._held_lock        (secret_broker/broker.py:338)     *)
(*                                                                         *)
(* Traceability of worker processes to code paths:                         *)
(*   - RenameCred:                                                         *)
(*       Broker.rename_credential (broker.py:1960) /                       *)
(*       Broker.delete_credential (broker.py:2042)                         *)
(*       -> _manage_guard (broker.py:1930)                                 *)
(*       -> credential_bindings (broker.py:1873-1884)                      *)
(*          -> with self._lock (broker.py:1877)                            *)
(*          -> active_plans() -> PlanStore.rows (plans.py:1590)            *)
(*          -> active_sessions() -> sweep_sessions (sessions.py:1192)      *)
(*             -> _ws_scope_ok (sessions.py:1198)                          *)
(*             -> _ws_scope_problem (wssessions.py:1178)                   *)
(*             -> _internal_hit -> _internal_secrets (broker.py:791)       *)
(*                -> with self._cfg_lock (SELF-DEADLOCK if WS_OPEN!)       *)
(*   - PlanTryUse:                                                         *)
(*       PlanStore.try_use (plans.py:1370)                                 *)
(*       -> live() = _plan_live (planflow.py:98)                           *)
(*       -> _internal_secrets (broker.py:791) -> with self._cfg_lock       *)
(*   - SweepSessions:                                                      *)
(*       SessionsMixin.sweep_sessions (sessions.py:1192) /                 *)
(*       WsMixin._ws_open (wssessions.py:1129) /                           *)
(*       SessionsMixin.session_status (sessions.py:1743)                   *)
(*       -> _ws_scope_ok / _ws_scope_problem -> _internal_secrets          *)
(*       -> with self._cfg_lock (broker.py:791)                            *)
(*   - CreateSessReq:                                                      *)
(*       Broker.create(mode="session") (broker.py:2180)                    *)
(*       -> session_counts (broker.py:2210) -> sweep_sessions              *)
(*       -> with self._sess_lock -> _ws_scope_ok -> with self._cfg_lock    *)
(*   - SubmitPlan:                                                         *)
(*       PlansMixin.submit_plan (planflow.py:178)                          *)
(*       -> plans.submit (planflow.py:183, plans.py:1207)                  *)
(*   - ExpireLocked:                                                       *)
(*       Broker._expire_locked (broker.py:4017, caller holds _lock)        *)
(*       -> _resolved -> _drop_held (broker.py:3929, _held_lock)           *)
(*       -> downloads.sweep (broker.py:4042, downloads.py:220, dl_lock)    *)
(*       -> _download_abandoned (broker.py:5510) -> plan_lock / sess_lock  *)
(***************************************************************************)

EXTENDS FiniteSets

CONSTANTS
    WS_OPEN,   \* TRUE if at least one WebSocket session is open
    HAS_KP,    \* TRUE if summarizer.key_providers is non-empty (vault summary key)
    FIX_MODEL  \* FALSE = actual code; TRUE = modeled fix (no _cfg_lock in _internal_secrets,
               \*   and credential_bindings checked with lock-ordered / non-nested locking)

Locks == {"cfg", "req", "sess", "plan", "dl", "held"}
Threads == {"RenameCred", "PlanTryUse", "SweepSessions", "CreateSessReq", "SubmitPlan", "ExpireLocked"}
NONE == "NONE"

VARIABLES
    owner,   \* [Locks -> Threads \cup {NONE}]
    pc       \* [Threads -> String]

vars == <<owner, pc>>

Acquire(t, l) ==
    /\ owner[l] = NONE
    /\ owner' = [owner EXCEPT ![l] = t]

Release(t, l) ==
    /\ owner[l] = t
    /\ owner' = [owner EXCEPT ![l] = NONE]

Init ==
    /\ owner = [l \in Locks |-> NONE]
    /\ pc = [t \in Threads |-> "idle"]

\* ---------------------------------------------------------------------------
\* Thread 1: RenameCred (broker.py:1960 / 2042 -> 1930 -> 1873-1884)
\* In FIX_MODEL, _internal_secrets reads self.cfg["secrets"] without _cfg_lock
\* (dict reference swap in refresh_catalog is atomic in CPython) AND
\* credential_bindings runs outside _cfg_lock (or _cfg_lock is strictly leaf).
\* ---------------------------------------------------------------------------
RenameCred_Start ==
    /\ pc["RenameCred"] = "idle"
    /\ IF FIX_MODEL THEN
           /\ pc' = [pc EXCEPT !["RenameCred"] = "fix_check_req"]
           /\ UNCHANGED owner
       ELSE
           /\ Acquire("RenameCred", "cfg")
           /\ pc' = [pc EXCEPT !["RenameCred"] = "bind_req_acq"]

RenameCred_BindReqAcq ==
    /\ pc["RenameCred"] = "bind_req_acq"
    /\ Acquire("RenameCred", "req")
    /\ pc' = [pc EXCEPT !["RenameCred"] = "bind_req_rel"]

RenameCred_BindReqRel ==
    /\ pc["RenameCred"] = "bind_req_rel"
    /\ Release("RenameCred", "req")
    /\ pc' = [pc EXCEPT !["RenameCred"] = "bind_plan_acq"]

RenameCred_BindPlanAcq ==
    /\ pc["RenameCred"] = "bind_plan_acq"
    /\ Acquire("RenameCred", "plan")
    /\ pc' = [pc EXCEPT !["RenameCred"] = "bind_plan_rel"]

RenameCred_BindPlanRel ==
    /\ pc["RenameCred"] = "bind_plan_rel"
    /\ Release("RenameCred", "plan")
    /\ pc' = [pc EXCEPT !["RenameCred"] = "bind_sess_acq"]

RenameCred_BindSessAcq ==
    /\ pc["RenameCred"] = "bind_sess_acq"
    /\ Acquire("RenameCred", "sess")
    /\ IF WS_OPEN /\ HAS_KP
       THEN pc' = [pc EXCEPT !["RenameCred"] = "bind_sess_cfg_reacq"]
       ELSE pc' = [pc EXCEPT !["RenameCred"] = "bind_sess_rel"]

\* Non-reentrant Lock re-acquisition of "cfg" while already holding "cfg" -> DEADLOCK!
RenameCred_BindSessCfgReacq ==
    /\ pc["RenameCred"] = "bind_sess_cfg_reacq"
    /\ Acquire("RenameCred", "cfg")   \* Always disabled because owner["cfg"] = "RenameCred"!
    /\ pc' = [pc EXCEPT !["RenameCred"] = "bind_sess_rel"]

RenameCred_BindSessRel ==
    /\ pc["RenameCred"] = "bind_sess_rel"
    /\ Release("RenameCred", "sess")
    /\ pc' = [pc EXCEPT !["RenameCred"] = "rel_cfg"]

RenameCred_RelCfg ==
    /\ pc["RenameCred"] = "rel_cfg"
    /\ Release("RenameCred", "cfg")
    /\ pc' = [pc EXCEPT !["RenameCred"] = "done"]

\* Fixed version: check bindings without holding cfg_lock, then take cfg_lock alone (leaf)
RenameCred_FixSteps ==
    \/ (/\ pc["RenameCred"] = "fix_check_req"
        /\ Acquire("RenameCred", "req")
        /\ pc' = [pc EXCEPT !["RenameCred"] = "fix_rel_req"])
    \/ (/\ pc["RenameCred"] = "fix_rel_req"
        /\ Release("RenameCred", "req")
        /\ pc' = [pc EXCEPT !["RenameCred"] = "fix_check_plan"])
    \/ (/\ pc["RenameCred"] = "fix_check_plan"
        /\ Acquire("RenameCred", "plan")
        /\ pc' = [pc EXCEPT !["RenameCred"] = "fix_rel_plan"])
    \/ (/\ pc["RenameCred"] = "fix_rel_plan"
        /\ Release("RenameCred", "plan")
        /\ pc' = [pc EXCEPT !["RenameCred"] = "fix_check_sess"])
    \/ (/\ pc["RenameCred"] = "fix_check_sess"
        /\ Acquire("RenameCred", "sess")
        /\ pc' = [pc EXCEPT !["RenameCred"] = "fix_rel_sess"])
    \/ (/\ pc["RenameCred"] = "fix_rel_sess"
        /\ Release("RenameCred", "sess")
        /\ pc' = [pc EXCEPT !["RenameCred"] = "fix_acq_cfg"])
    \/ (/\ pc["RenameCred"] = "fix_acq_cfg"
        /\ Acquire("RenameCred", "cfg")
        /\ pc' = [pc EXCEPT !["RenameCred"] = "rel_cfg"])

\* ---------------------------------------------------------------------------
\* Thread 2: PlanTryUse (plans.py:1370 -> planflow.py:98 -> broker.py:791)
\* ---------------------------------------------------------------------------
PlanTryUse_Steps ==
    \/ (/\ pc["PlanTryUse"] = "idle"
        /\ Acquire("PlanTryUse", "plan")
        /\ IF HAS_KP /\ ~FIX_MODEL
           THEN pc' = [pc EXCEPT !["PlanTryUse"] = "acq_cfg"]
           ELSE pc' = [pc EXCEPT !["PlanTryUse"] = "rel_plan"])
    \/ (/\ pc["PlanTryUse"] = "acq_cfg"
        /\ Acquire("PlanTryUse", "cfg")
        /\ pc' = [pc EXCEPT !["PlanTryUse"] = "rel_cfg"])
    \/ (/\ pc["PlanTryUse"] = "rel_cfg"
        /\ Release("PlanTryUse", "cfg")
        /\ pc' = [pc EXCEPT !["PlanTryUse"] = "rel_plan"])
    \/ (/\ pc["PlanTryUse"] = "rel_plan"
        /\ Release("PlanTryUse", "plan")
        /\ pc' = [pc EXCEPT !["PlanTryUse"] = "done"])

\* ---------------------------------------------------------------------------
\* Thread 3: SweepSessions / WsOpen / SessionStatus
\* (sessions.py:1192 / wssessions.py:1129 / sessions.py:1743 -> broker.py:791)
\* ---------------------------------------------------------------------------
SweepSessions_Steps ==
    \/ (/\ pc["SweepSessions"] = "idle"
        /\ Acquire("SweepSessions", "sess")
        /\ IF WS_OPEN /\ HAS_KP /\ ~FIX_MODEL
           THEN pc' = [pc EXCEPT !["SweepSessions"] = "acq_cfg"]
           ELSE pc' = [pc EXCEPT !["SweepSessions"] = "rel_sess"])
    \/ (/\ pc["SweepSessions"] = "acq_cfg"
        /\ Acquire("SweepSessions", "cfg")
        /\ pc' = [pc EXCEPT !["SweepSessions"] = "rel_cfg"])
    \/ (/\ pc["SweepSessions"] = "rel_cfg"
        /\ Release("SweepSessions", "cfg")
        /\ pc' = [pc EXCEPT !["SweepSessions"] = "rel_sess"])
    \/ (/\ pc["SweepSessions"] = "rel_sess"
        /\ Release("SweepSessions", "sess")
        /\ pc' = [pc EXCEPT !["SweepSessions"] = "done"])

\* ---------------------------------------------------------------------------
\* Thread 4: CreateSessReq (broker.py:2180 -> 2210 -> sessions.py:1225 -> 1192)
\* ---------------------------------------------------------------------------
CreateSessReq_Steps ==
    \/ (/\ pc["CreateSessReq"] = "idle"
        /\ Acquire("CreateSessReq", "req")
        /\ pc' = [pc EXCEPT !["CreateSessReq"] = "acq_sess"])
    \/ (/\ pc["CreateSessReq"] = "acq_sess"
        /\ Acquire("CreateSessReq", "sess")
        /\ IF WS_OPEN /\ HAS_KP /\ ~FIX_MODEL
           THEN pc' = [pc EXCEPT !["CreateSessReq"] = "acq_cfg"]
           ELSE pc' = [pc EXCEPT !["CreateSessReq"] = "rel_sess"])
    \/ (/\ pc["CreateSessReq"] = "acq_cfg"
        /\ Acquire("CreateSessReq", "cfg")
        /\ pc' = [pc EXCEPT !["CreateSessReq"] = "rel_cfg"])
    \/ (/\ pc["CreateSessReq"] = "rel_cfg"
        /\ Release("CreateSessReq", "cfg")
        /\ pc' = [pc EXCEPT !["CreateSessReq"] = "rel_sess"])
    \/ (/\ pc["CreateSessReq"] = "rel_sess"
        /\ Release("CreateSessReq", "sess")
        /\ pc' = [pc EXCEPT !["CreateSessReq"] = "rel_req"])
    \/ (/\ pc["CreateSessReq"] = "rel_req"
        /\ Release("CreateSessReq", "req")
        /\ pc' = [pc EXCEPT !["CreateSessReq"] = "done"])

\* ---------------------------------------------------------------------------
\* Thread 5: SubmitPlan (planflow.py:178 -> 183 -> plans.py:1207)
\* ---------------------------------------------------------------------------
SubmitPlan_Steps ==
    \/ (/\ pc["SubmitPlan"] = "idle"
        /\ Acquire("SubmitPlan", "req")
        /\ pc' = [pc EXCEPT !["SubmitPlan"] = "acq_plan"])
    \/ (/\ pc["SubmitPlan"] = "acq_plan"
        /\ Acquire("SubmitPlan", "plan")
        /\ pc' = [pc EXCEPT !["SubmitPlan"] = "rel_plan"])
    \/ (/\ pc["SubmitPlan"] = "rel_plan"
        /\ Release("SubmitPlan", "plan")
        /\ pc' = [pc EXCEPT !["SubmitPlan"] = "rel_req"])
    \/ (/\ pc["SubmitPlan"] = "rel_req"
        /\ Release("SubmitPlan", "req")
        /\ pc' = [pc EXCEPT !["SubmitPlan"] = "done"])

\* ---------------------------------------------------------------------------
\* Thread 6: ExpireLocked (broker.py:4017 -> 4034/4042 -> downloads.py:220 -> 5510)
\* ---------------------------------------------------------------------------
ExpireLocked_Steps ==
    \/ (/\ pc["ExpireLocked"] = "idle"
        /\ Acquire("ExpireLocked", "req")
        /\ pc' = [pc EXCEPT !["ExpireLocked"] = "acq_held"])
    \/ (/\ pc["ExpireLocked"] = "acq_held"
        /\ Acquire("ExpireLocked", "held")
        /\ pc' = [pc EXCEPT !["ExpireLocked"] = "rel_held"])
    \/ (/\ pc["ExpireLocked"] = "rel_held"
        /\ Release("ExpireLocked", "held")
        /\ pc' = [pc EXCEPT !["ExpireLocked"] = "acq_dl"])
    \/ (/\ pc["ExpireLocked"] = "acq_dl"
        /\ Acquire("ExpireLocked", "dl")
        /\ pc' = [pc EXCEPT !["ExpireLocked"] = "rel_dl"])
    \/ (/\ pc["ExpireLocked"] = "rel_dl"
        /\ Release("ExpireLocked", "dl")
        /\ pc' = [pc EXCEPT !["ExpireLocked"] = "acq_plan"])
    \/ (/\ pc["ExpireLocked"] = "acq_plan"
        /\ Acquire("ExpireLocked", "plan")
        /\ pc' = [pc EXCEPT !["ExpireLocked"] = "rel_plan"])
    \/ (/\ pc["ExpireLocked"] = "rel_plan"
        /\ Release("ExpireLocked", "plan")
        /\ pc' = [pc EXCEPT !["ExpireLocked"] = "rel_req"])
    \/ (/\ pc["ExpireLocked"] = "rel_req"
        /\ Release("ExpireLocked", "req")
        /\ pc' = [pc EXCEPT !["ExpireLocked"] = "done"])

\* Terminal stutter only once ALL threads have completed cleanly
AllDone ==
    /\ \A t \in Threads : pc[t] = "done"
    /\ UNCHANGED vars

Next ==
    \/ RenameCred_Start
    \/ RenameCred_BindReqAcq
    \/ RenameCred_BindReqRel
    \/ RenameCred_BindPlanAcq
    \/ RenameCred_BindPlanRel
    \/ RenameCred_BindSessAcq
    \/ RenameCred_BindSessCfgReacq
    \/ RenameCred_BindSessRel
    \/ RenameCred_RelCfg
    \/ RenameCred_FixSteps
    \/ PlanTryUse_Steps
    \/ SweepSessions_Steps
    \/ CreateSessReq_Steps
    \/ SubmitPlan_Steps
    \/ ExpireLocked_Steps
    \/ AllDone

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Invariants:
\*   1. TLC checks global deadlock freedom automatically (when AllDone is FALSE
\*      and no Next action is enabled, TLC reports Deadlock!).
\*   2. NoSelfReentry: no thread reaches the self-reentry deadlock state.
\*   3. NoActiveWaitCycle: explicit 2-cycle / 3-cycle check so TLC catches
\*      partial deadlocks even while unrelated threads can still make steps!
\* ---------------------------------------------------------------------------
WaitingFor(t) ==
    CASE pc[t] = "bind_req_acq"        -> "req"
      [] pc[t] = "bind_plan_acq"       -> "plan"
      [] pc[t] = "bind_sess_acq"       -> "sess"
      [] pc[t] = "bind_sess_cfg_reacq" -> "cfg"
      [] pc[t] = "acq_cfg"             -> "cfg"
      [] pc[t] = "acq_sess"            -> "sess"
      [] pc[t] = "acq_plan"            -> "plan"
      [] pc[t] = "acq_held"            -> "held"
      [] pc[t] = "acq_dl"              -> "dl"
      [] pc[t] = "fix_check_req"       -> "req"
      [] pc[t] = "fix_check_plan"      -> "plan"
      [] pc[t] = "fix_check_sess"      -> "sess"
      [] pc[t] = "fix_acq_cfg"         -> "cfg"
      [] OTHER                         -> NONE

NoSelfDeadlock ==
    \A t \in Threads :
        WaitingFor(t) # NONE => owner[WaitingFor(t)] # t

NoTwoThreadDeadlock ==
    \A t1, t2 \in Threads :
        (t1 # t2 /\ WaitingFor(t1) # NONE /\ WaitingFor(t2) # NONE) =>
            ~(owner[WaitingFor(t1)] = t2 /\ owner[WaitingFor(t2)] = t1)

NoThreeThreadDeadlock ==
    \A t1, t2, t3 \in Threads :
        (t1 # t2 /\ t2 # t3 /\ t1 # t3
         /\ WaitingFor(t1) # NONE /\ WaitingFor(t2) # NONE /\ WaitingFor(t3) # NONE) =>
            ~(owner[WaitingFor(t1)] = t2 /\ owner[WaitingFor(t2)] = t3 /\ owner[WaitingFor(t3)] = t1)

AllLocksReleasedWhenDone ==
    (\A t \in Threads : pc[t] = "done") => (\A l \in Locks : owner[l] = NONE)

=============================================================================
