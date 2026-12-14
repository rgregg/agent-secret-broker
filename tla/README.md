# TLA+ Formal Verification Specifications

This directory contains the TLA+ formal specifications and TLC model-checker configurations created during the concurrency audit of `agent-secret-broker` (baselined against commit `db189b2`).

The audit modeled the concurrency-critical subsystems across the Python broker (`secret_broker/`) and the Rust approver core (`crates/asb-approver-core/`), uncovering **12 concurrency, deadlock, TOCTOU, and state-machine findings (F1–F12)** and confirming several core security invariants under the modeled assumptions. The top 10 findings (**F1–F10**, Critical through Medium) are addressed in [PR #107](https://github.com/rgregg/agent-secret-broker/pull/107); **F11** and **F12** are low-severity reliability follow-ups.

## Specifications

| Specification | Modeled Subsystem & Source Files | Key Invariants & Properties |
|---|---|---|
| [`BrokerLockOrder.tla`](BrokerLockOrder.tla) | Global broker lock graph across `_cfg_lock`, `_lock`, `_sess_lock`, `plans._lock`, `downloads._lock`, and `_held_lock` (`secret_broker/broker.py`, `sessions.py`, `wssessions.py`, `plans.py`, `planflow.py`, `downloads.py`). | `NoSelfDeadlock`, `NoTwoThreadDeadlock`, `NoThreeThreadDeadlock`, `AllLocksReleasedWhenDone`, plus global TLC deadlock freedom. |
| [`ApprovalLifecycle.tla`](ApprovalLifecycle.tla) | Request approval claim, presence-hold notification release (`_release_held`), expiry, client revocation (`revoke_client`), and one-time result delivery (`secret_broker/broker.py`, `clients.py`, `planflow.py`). | `NoDoubleExecution`, `NoDoubleDelivery`, `NoSideEffectWhenFailed`, `NoGrantAfterClientPurge`, `NoOrphanedLiveNotification`, `NoSpecWipedMidRelease` (`store`), `NoPlanSplitBrain` (`plan`), and liveness `EventuallyTerminates`. |
| [`CatalogAndCredLifecycle.tla`](CatalogAndCredLifecycle.tla) | Catalog refresh generation counter (`_cfg_gen`), credential CRUD, and rename/delete binding checks (`secret_broker/broker.py`). | `NoLostCreate`, `NoResurrectedDelete`, `NoDeleteWhileBound`. |
| [`SessionsAndWsHeld.tla`](SessionsAndWsHeld.tla) | HTTP/WS session open vs. `disable_client`/`enable_client`, WebSocket held-message (`_ws_hold`) initialization vs. `decide_via`, and download ticket late-redeem wakeup (`secret_broker/sessions.py`, `wssessions.py`, `clients.py`, `downloads.py`, `broker.py`). | `NoZombieSessionAfterDisable`, `WsDeniedTypeAlwaysRecorded`, `WsApprovedHasFields`, `DownloadWaiterWokenOnLateRedeem`. |
| [`PlanStateMachine.tla`](PlanStateMachine.tla) | Plan approval claim vs. pending expiry, concurrent `try_use`, download hand-off, idempotent refund/release, revoke, close, and sweeper (`secret_broker/plans.py`, `planflow.py`, `downloads.py`, `broker.py`). | `UsesNeverExceedMax`, `SentNeverExceedsMax`, `InflightNeverExceedsMax`, `InflightMatchesActiveHolders`, `ExhaustedOnlyWhenDrained`, `NoLeakedSlotWhenDone`, `NoApproveFailureAfterHumanClaim`. |
| [`ApproverClientSync.tla`](ApproverClientSync.tla) | Rust approver long-poll feed (`PendingFeed`) vs. local `decide`/`remove`, and OIDC token refresh vs. sign-out (`crates/asb-approver-core/src/{feed.rs,oidc.rs,api.rs}`). | `NoSignOutClobber`, `NoResurrectedDecidedRequest`, `NoDuplicateBanner`, `AtMostOneRefreshForExpiredT1`. |

### Verified-Safe Baseline Properties

Under the modeled assumptions, TLC also confirmed these critical properties held even on the pre-fix baseline:

- **Single-decision claim and one-time delivery** (`NoDoubleExecution`, `NoDoubleDelivery` in `ApprovalLifecycle.tla`).
- **Plan use caps, in-flight slot accounting, download hand-off, and idempotent refund/release** (`UsesNeverExceedMax`, `SentNeverExceedsMax`, `InflightNeverExceedsMax`, `InflightMatchesActiveHolders`, `ExhaustedOnlyWhenDrained`, `NoLeakedSlotWhenDone` in `PlanStateMachine.tla` for both `MAX_INFLIGHT = 1` and `MAX_INFLIGHT = 2`).
- **OIDC sign-out epoch protection** (`NoSignOutClobber` in `ApproverClientSync.tla`).

### Approval options and unreachable exec hosts (not a model change)

The approval options (`docs/proposals/approval-options.md`) change which standing approval is tried for a new
request (exact, then ceiling, then any; this client's before an any-client one), not how a request is claimed: a grant
is still consulted only in `_assess_and_route`, before the request is exposed, and a grant decision still goes through
the single `decide_via` claim. A remote command answered `unreachable` before approval takes one more lock-checked
transition from `pending` to its final state, the same shape as expiry: it runs only while the request is `checking`
(hidden from every channel, and an approve is refused with 400 until the check is done), and it and a racing deny both
test `status == "pending"` under `Broker._lock`, so exactly one wins. `NoDoubleExecution` and `NoDoubleDelivery` in
`ApprovalLifecycle.tla` therefore cover it without a new action; the model was not changed.

## TLC Configurations

Each module uses a boolean constant (`FIX_MODEL` or `FIX_PENDING_EXP`) so the same model can both verify the fixed design and reproduce the historical pre-fix counterexamples.

### Fixed-Design & Liveness Configurations (Must Pass)

All 8 configurations below verify the fixed design (`FIX_MODEL = TRUE` / `FIX_PENDING_EXP = TRUE`) and must pass with **0 errors and 0 deadlocks**:

| Config | Spec | Checked Properties | States Generated | Distinct States |
|---|---|---|---:|---:|
| `BrokerLockOrder_Fixed.cfg` | `BrokerLockOrder.tla` | Lock-order invariants + deadlock freedom (`WS_OPEN = TRUE, HAS_KP = TRUE`) | 11,858 | 4,224 |
| `ApprovalLifecycle_Fixed.cfg` | `ApprovalLifecycle.tla` | All 5 HTTP approval safety invariants | 286 | 135 |
| `ApprovalLifecycle_Liveness.cfg` | `ApprovalLifecycle.tla` | All 5 HTTP safety invariants + `EventuallyTerminates` (`FairSpec`) | 286 | 135 |
| `CatalogAndCredLifecycle_Fixed.cfg` | `CatalogAndCredLifecycle.tla` | `NoLostCreate`, `NoResurrectedDelete`, `NoDeleteWhileBound` | 155 | 73 |
| `SessionsAndWsHeld_Fixed.cfg` | `SessionsAndWsHeld.tla` | Session disable, WS held-message init, and download wakeup invariants | 620 | 210 |
| `PlanStateMachine_Fixed.cfg` | `PlanStateMachine.tla` | All 7 plan invariants (`MAX_USES = 2, MAX_INFLIGHT = 1`) | 1,764 | 729 |
| `PlanStateMachine_Inflight2_Fixed.cfg` | `PlanStateMachine.tla` | All 7 plan invariants (`MAX_USES = 2, MAX_INFLIGHT = 2`) | 3,332 | 1,261 |
| `ApproverClientSync_Fixed.cfg` | `ApproverClientSync.tla` | Feed sync, banner deduplication, OIDC sign-out & refresh coalescing | 1,501 | 616 |

### Historical Pre-Fix Counterexample Configurations

These 12 configurations set `FIX_MODEL = FALSE` (or `FIX_PENDING_EXP = FALSE`) to reproduce the pre-fix counterexamples found during the audit:

| Config | Spec | Reproduces | Finding(s) | Status |
|---|---|---|---|---|
| `BrokerLockOrder_OnlySelf.cfg` | `BrokerLockOrder.tla` | Single-thread self-deadlock on non-reentrant `_cfg_lock` via WS session sweep (run with `-deadlock`) | F1 (Critical) | Fixed in PR #107 |
| `BrokerLockOrder_OnlyTwoThread.cfg` | `BrokerLockOrder.tla` | 2-thread AB-BA deadlock (`_cfg_lock` <-> `plans._lock`) | F1 (Critical) | Fixed in PR #107 |
| `BrokerLockOrder_SelfDeadlock.cfg` | `BrokerLockOrder.tla` | Multi-thread & self-deadlock cycles (`WS_OPEN = TRUE`) | F1 (Critical) | Fixed in PR #107 |
| `BrokerLockOrder_ABBA.cfg` | `BrokerLockOrder.tla` | 2- and 3-thread lock cycles (`WS_OPEN = FALSE`) | F1 (Critical) | Fixed in PR #107 |
| `ApprovalLifecycle_Http.cfg` | `ApprovalLifecycle.tla` | `_release_held` failure overwriting `"deciding"` (`NoSideEffectWhenFailed`), post-revocation grant creation (`NoGrantAfterClientPurge`), unresolved held notification (`NoOrphanedLiveNotification`) | F2 (High), F3 (High), F9 (Medium) | Fixed in PR #107 |
| `ApprovalLifecycle_Store.cfg` | `ApprovalLifecycle.tla` | `_release_held` failure wiping `req.spec["value"]`/`secret` mid-store (`NoSpecWipedMidRelease`) | F2 (High) | Fixed in PR #107 |
| `ApprovalLifecycle_Plan.cfg` | `ApprovalLifecycle.tla` | `_release_held` failure causing plan split-brain (`NoPlanSplitBrain`) | F2 (High) | Fixed in PR #107 |
| `CatalogAndCredLifecycle.cfg` | `CatalogAndCredLifecycle.tla` | Missing `_cfg_gen` bump erasing creates / resurrecting deletes (`NoLostCreate`, `NoResurrectedDelete`); `credential_bindings` TOCTOU & missing `"deciding"`/`"running"` check (`NoDeleteWhileBound`) | F6 (Medium), F7 (Medium) | Fixed in PR #107 |
| `SessionsAndWsHeld.cfg` | `SessionsAndWsHeld.tla` | WS `_ws_hold` init race bypassing `denied_types` (`WsDeniedTypeAlwaysRecorded`, `WsApprovedHasFields`), HTTP `_session_open` surviving `disable_client` (`NoZombieSessionAfterDisable`), download late-redeem missing `notify_all` (`DownloadWaiterWokenOnLateRedeem`) | F4 (High), F5 (High), F11 (Low) | F4 & F5 fixed in PR #107; F11 follow-up |
| `PlanStateMachine.cfg` | `PlanStateMachine.tla` | `PlanStore.sweep` expiring pending plan after `decide_via` claimed it (`NoApproveFailureAfterHumanClaim`) | F10 (Medium) | Fixed in PR #107 |
| `ApproverClientSync.cfg` | `ApproverClientSync.tla` | Stale long-poll resurrecting locally decided request (`NoResurrectedDecidedRequest`); redundant IdP refresh on concurrent 401s (`AtMostOneRefreshForExpiredT1`) | F8 (Medium), F12 (Low) | F8 fixed in PR #107; F12 follow-up |
| `ApproverClientSync_Banner.cfg` | `ApproverClientSync.tla` | Stale long-poll re-firing duplicate notification banner (`NoDuplicateBanner`) | F8 (Medium) | Fixed in PR #107 |

## Running TLC Locally

### 1. Download `tla2tools.jar`

Download the TLA+ tools JAR outside the repository (for example, to `/tmp/tla2tools.jar`):

```sh
curl -fsSL -o /tmp/tla2tools.jar \
  https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar
```

### 2. Verify All Fixed-Design & Liveness Models

Run the helper script from the repository root. It uses `java` if installed on `PATH`, or falls back to Docker (`eclipse-temurin:21-jre`, overrideable via `TLC_DOCKER_IMAGE`), and exits non-zero if any model fails:

```sh
./tla/check.sh
```

You can override the JAR path, worker count, or Docker image with environment variables:

```sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar TLC_WORKERS=4 ./tla/check.sh
```

### 3. Run Individual Models Directly

With a local JVM (Java 17+):

```sh
cd tla
java -XX:+UseParallelGC -cp /tmp/tla2tools.jar tlc2.TLC \
  -workers auto -cleanup \
  -config BrokerLockOrder_Fixed.cfg \
  BrokerLockOrder.tla
```

With Docker (no local JDK required):

```sh
docker run --rm \
  -v "$PWD/tla:/work:ro" \
  -v /tmp/tla2tools.jar:/tla2tools.jar:ro \
  -w /work \
  eclipse-temurin:21-jre \
  java -XX:+UseParallelGC -cp /tla2tools.jar tlc2.TLC \
  -workers auto -cleanup -metadir /tmp/tlc-states \
  -config BrokerLockOrder_Fixed.cfg \
  BrokerLockOrder.tla
```

### 4. Reproduce a Historical Counterexample

Run any pre-fix `.cfg` directly (add `-continue` to collect all invariant violations in a single run, or `-deadlock` for `BrokerLockOrder_OnlySelf.cfg` to reach the single-thread self-deadlock past multi-thread deadlock states):

```sh
cd tla
java -XX:+UseParallelGC -cp /tmp/tla2tools.jar tlc2.TLC \
  -workers auto -cleanup -continue \
  -config ApprovalLifecycle_Http.cfg \
  ApprovalLifecycle.tla
```
