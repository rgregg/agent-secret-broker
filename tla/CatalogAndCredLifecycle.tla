----------------------- MODULE CatalogAndCredLifecycle -----------------------
(***************************************************************************)
(* Formal TLA+ model of catalog refresh generation tracking (_cfg_gen),    *)
(* credential creation/modification/rename/delete, and binding TOCTOU      *)
(* in secret_broker/broker.py (commit db189b2f4f75a66581b9a3427bc479964d89207d). *)
(*                                                                         *)
(* Code traceability:                                                      *)
(*   - Broker.refresh_catalog (broker.py:681-768):                         *)
(*       :691 gen = self._cfg_gen                                          *)
(*       :692 rows = self.backend.catalog()   (outside _cfg_lock)          *)
(*       :739-747 with self._cfg_lock:                                     *)
(*         if self._cfg_gen == gen: self.cfg["secrets"] = out              *)
(*   - Broker._create_item (broker.py:5193-5206) &                         *)
(*     Broker._credential_store (broker.py:5292-5331):                     *)
(*       Writes vault item, then under _cfg_lock sets                      *)
(*       self.cfg["secrets"][name] = entry WITHOUT bumping self._cfg_gen!  *)
(*   - Broker.set_credential_meta (broker.py:1555-1576) &                  *)
(*     add_value (:1725-1754) & remove_value (:1770-1815) &                *)
(*     rename_credential (:1960-1990) & delete_credential (:2042-2052):    *)
(*       Writes vault under _cfg_lock WITHOUT bumping self._cfg_gen;       *)
(*       releases _cfg_lock, then calls self._refresh_if(0) outside lock.  *)
(*   - Broker.rename_credential (broker.py:1936-1992) &                    *)
(*     Broker.delete_credential (broker.py:2030-2054):                     *)
(*       :1873-1884 credential_bindings(name) takes _lock (counts ONLY     *)
(*         status == "pending", NOT "deciding"/"running"!) and releases    *)
(*         _lock BEFORE vault rename/delete!                               *)
(*       :1952-1955 checks new_name not in cfg["secrets"] OUTSIDE _cfg_lock*)
(*   - Broker.create (broker.py:2180-2248):                                *)
(*       Takes _lock (NOT _cfg_lock) to enqueue pending request for cred.  *)
(***************************************************************************)

EXTENDS Naturals

CONSTANTS
    FIX_MODEL   \* FALSE = actual code; TRUE = modeled fix

Creds == {"c1", "c2"}
Versions == {0, 1, 2}   \* 0 = absent, 1 = old meta, 2 = new meta (created or updated)

VARIABLES
    vault,          \* [Creds -> Versions]
    mem_cat,        \* [Creds -> Versions]  (self.cfg["secrets"])
    cfg_gen,        \* Nat                  (self._cfg_gen)
    ref_pc,         \* "idle" | "read" | "done"
    ref_gen,        \* snapshot of cfg_gen taken at broker.py:691
    ref_snap,       \* snapshot of vault read at broker.py:692
    op_pc,          \* "idle" | "done"
    create_done,    \* TRUE once _create_item("c2") wrote vault + mem_cat
    meta_done,      \* TRUE once set_credential_meta("c1", v2) wrote vault
    del_pc,         \* "idle" | "checked_bindings" | "deleted"
    req_bound,      \* "none" | "pending" | "deciding"  (request bound to "c1")
    deleted_while_bound  \* witness flag

vars == <<vault, mem_cat, cfg_gen, ref_pc, ref_gen, ref_snap, op_pc,
          create_done, meta_done, del_pc, req_bound, deleted_while_bound>>

Init ==
    /\ vault = [c \in Creds |-> IF c = "c1" THEN 1 ELSE 0]
    /\ mem_cat = [c \in Creds |-> IF c = "c1" THEN 1 ELSE 0]
    /\ cfg_gen = 0
    /\ ref_pc = "idle"
    /\ ref_gen = 0
    /\ ref_snap = [c \in Creds |-> 0]
    /\ op_pc = "idle"
    /\ create_done = FALSE
    /\ meta_done = FALSE
    /\ del_pc = "idle"
    /\ req_bound = "none"
    /\ deleted_while_bound = FALSE

\* ---------------------------------------------------------------------------
\* Concurrent background refresh_catalog (broker.py:681-747)
\* ---------------------------------------------------------------------------
Refresh_StartRead ==
    /\ ref_pc = "idle"
    /\ ref_pc' = "read"
    /\ ref_gen' = cfg_gen         \* broker.py:691
    /\ ref_snap' = vault          \* broker.py:692 (outside _cfg_lock)
    /\ UNCHANGED <<vault, mem_cat, cfg_gen, op_pc, create_done, meta_done,
                   del_pc, req_bound, deleted_while_bound>>

Refresh_Commit ==
    /\ ref_pc = "read"
    /\ ref_pc' = "done"
    /\ IF cfg_gen = ref_gen THEN  \* broker.py:740
           mem_cat' = ref_snap    \* broker.py:742
       ELSE
           UNCHANGED mem_cat
    /\ UNCHANGED <<vault, cfg_gen, ref_gen, ref_snap, op_pc, create_done,
                   meta_done, del_pc, req_bound, deleted_while_bound>>

\* ---------------------------------------------------------------------------
\* _create_item / _credential_store for "c2" (broker.py:5203-5206, 5324-5327)
\* ---------------------------------------------------------------------------
CreateItem_C2 ==
    /\ op_pc = "idle"
    /\ vault["c2"] = 0
    /\ vault' = [vault EXCEPT !["c2"] = 2]
    /\ mem_cat' = [mem_cat EXCEPT !["c2"] = 2]
    /\ cfg_gen' = IF FIX_MODEL THEN cfg_gen + 1 ELSE cfg_gen   \* BUG: actual code omits += 1!
    /\ op_pc' = "done"
    /\ create_done' = TRUE
    /\ UNCHANGED <<ref_pc, ref_gen, ref_snap, meta_done, del_pc, req_bound,
                   deleted_while_bound>>

\* ---------------------------------------------------------------------------
\* set_credential_meta on "c1" (broker.py:1555-1576)
\* Writes vault under _cfg_lock; does NOT bump _cfg_gen in actual code!
\* ---------------------------------------------------------------------------
SetMeta_C1 ==
    /\ op_pc = "idle"
    /\ vault["c1"] = 1
    /\ del_pc = "idle"
    /\ vault' = [vault EXCEPT !["c1"] = 2]
    /\ mem_cat' = IF FIX_MODEL THEN [mem_cat EXCEPT !["c1"] = 2] ELSE mem_cat
    /\ cfg_gen' = IF FIX_MODEL THEN cfg_gen + 1 ELSE cfg_gen   \* BUG: actual code omits += 1!
    /\ op_pc' = "done"
    /\ meta_done' = TRUE
    /\ UNCHANGED <<ref_pc, ref_gen, ref_snap, create_done, del_pc, req_bound,
                   deleted_while_bound>>

\* ---------------------------------------------------------------------------
\* Agent request creation / approval claiming "c1" (broker.py:2180, 4696)
\* Note: Broker.create takes _lock, NOT _cfg_lock!
\* ---------------------------------------------------------------------------
Agent_CreateReq_C1 ==
    /\ req_bound = "none"
    /\ mem_cat["c1"] # 0
    /\ ~(FIX_MODEL /\ del_pc = "checked_bindings")  \* Fix holds exclusion/tombstone across check+delete
    /\ req_bound' = "pending"
    /\ UNCHANGED <<vault, mem_cat, cfg_gen, ref_pc, ref_gen, ref_snap, op_pc,
                   create_done, meta_done, del_pc, deleted_while_bound>>

Human_ClaimReq_C1 ==
    /\ req_bound = "pending"
    /\ req_bound' = "deciding"    \* approved and currently releasing in background!
    /\ UNCHANGED <<vault, mem_cat, cfg_gen, ref_pc, ref_gen, ref_snap, op_pc,
                   create_done, meta_done, del_pc, deleted_while_bound>>

\* ---------------------------------------------------------------------------
\* delete_credential("c1") / rename_credential("c1") (broker.py:1873-2054)
\* Step 1: credential_bindings("c1") checks pending count under _lock, then RELEASES _lock!
\*         AND only checks r.status == "pending" (ignoring "deciding"/"running")!
\* ---------------------------------------------------------------------------
Delete_CheckBindings ==
    /\ del_pc = "idle"
    /\ mem_cat["c1"] # 0
    /\ IF FIX_MODEL THEN
           req_bound = "none"     \* Fix checks pending/deciding/running AND blocks new binds
       ELSE
           req_bound # "pending"  \* BUG 1: ignores "deciding"/"running"!
    /\ del_pc' = "checked_bindings"
    /\ UNCHANGED <<vault, mem_cat, cfg_gen, ref_pc, ref_gen, ref_snap, op_pc,
                   create_done, meta_done, req_bound, deleted_while_bound>>

\* Step 2: executes backend.delete(item) after _lock was released!
Delete_Execute ==
    /\ del_pc = "checked_bindings"
    /\ vault' = [vault EXCEPT !["c1"] = 0]
    /\ mem_cat' = [mem_cat EXCEPT !["c1"] = 0]
    /\ cfg_gen' = IF FIX_MODEL THEN cfg_gen + 1 ELSE cfg_gen
    /\ del_pc' = "deleted"
    /\ deleted_while_bound' = (req_bound # "none")
    /\ UNCHANGED <<ref_pc, ref_gen, ref_snap, op_pc, create_done, meta_done, req_bound>>

DoneStutter ==
    /\ ref_pc = "done"
    /\ (op_pc = "done" \/ del_pc = "deleted")
    /\ UNCHANGED vars

Next ==
    \/ Refresh_StartRead
    \/ Refresh_Commit
    \/ CreateItem_C2
    \/ SetMeta_C1
    \/ Agent_CreateReq_C1
    \/ Human_ClaimReq_C1
    \/ Delete_CheckBindings
    \/ Delete_Execute
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------
\* Once _create_item("c2") commits, a stale concurrent refresh_catalog MUST NOT
\* erase "c2" from self.cfg["secrets"]!
NoLostCreate ==
    create_done => mem_cat["c2"] = 2

\* Once delete_credential("c1") deletes "c1", a stale concurrent refresh_catalog
\* MUST NOT resurrect "c1" in self.cfg["secrets"]!
NoResurrectedDelete ==
    (del_pc = "deleted") => mem_cat["c1"] = 0

\* A credential must NEVER be deleted/renamed while an active request (pending
\* OR deciding/running) is bound to it!
NoDeleteWhileBound ==
    ~deleted_while_bound

=============================================================================
