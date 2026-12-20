# Xenia asynchronous effect-dispatch lifecycle v0.1

## Status and scope

This is an executable local state-machine model for issue #545. It is not yet wired into Xenia's live senders and does not claim durable persistence, authenticated evidence, or peer receipt. The preregistered benchmark is explicitly unmeasured.

The central contract is:

- The short local transition in begin_dispatch is the logical dispatch-admission linearization point.
- If that transition precedes revocation, the send is already admitted and may finish after revocation.
- If revocation precedes that transition, no send admission is issued.
- No gate mutex is held across the async transport future.
- Dropping/cancelling the in-flight guard records UNKNOWN. UNKNOWN blocks new mutations until an independently authenticated reconciliation receipt is supplied.
- A successful local transport call is only TransportAccepted. It is not PeerObserved, decoded, applied, rendered, played, or displayed.

This is a precise and implementable meaning of revocation. It is not a claim that a physical socket write cannot occur after the revocation call returns: a send logically admitted first may be polled or complete later. A stronger physical stop guarantee would require transport-owner serialization, cancellation guarantees from the concrete carrier, and a separate proof that the write had not crossed its irreversible boundary.

## Why a separate model is needed

The synchronous effect-commit gate (#532) intentionally serializes a short, bounded local effect closure under one lock. It explicitly must not be held over an async network operation. Conversely, a one-time allow_frame_flow() followed by an unlocked await leaves the ordering contract implicit.

The async dispatch gate makes that contract explicit without keeping a lock across I/O. It distinguishes:

1. Prepared: external authorization has been checked and the stable operation ID is reserved.
2. InFlight: begin_dispatch has won against local revocation; transport dispatch may now proceed.
3. AcceptedByTransport: the carrier API returned success for the complete envelope.
4. Unknown: transport was invoked but completion is ambiguous, or the in-flight guard was dropped.
5. CancelledBeforeDispatch: a prepared permit was dropped or invalidated before dispatch.
6. Reconciled: an external verifier has authenticated a receipt resolving the exact UNKNOWN operation.

Operation IDs are deterministically derived using BLAKE3-128 over the session fingerprint, authority epoch, permission lane, direction, monotonic per-session operation sequence, and context digest. The sequence never resets across rekey/regrant or process restart; its high-water mark must be recovered from durable evidence before the gate accepts new work. On restart, every WAL Attempted operation without a terminal owner result must also be supplied to `DispatchRecoveryState::unresolved_unknowns`; restore validates those identities and reinstates the UNKNOWN admission barrier before returning. Restoring only the high-water mark is insufficient and must not be used for a resumed session. A completed operation cannot be replayed by presenting an old sequence.

The active map retains only prepared, in-flight and UNKNOWN operations. Accepted/cancelled operations are retired from that map; the 4,096 limit is an outstanding-operation bound, not a lifetime-operation bound. A bounded 1,024-entry reconciliation cache provides recent in-memory idempotency; the durable WAL is the long-term source of truth. Prepared, in-flight and unknown counts are maintained incrementally, so admission, reactivation eligibility and snapshots do not scan the active map. Revocation still scans the bounded outstanding set to return exact in-flight operation IDs. Long-term duplicate prevention after restart is therefore a joint invariant of the gate plus recovered WAL sequence high-water mark, not of this in-memory gate alone.

## Concurrency and adversarial qualification

The current code contains a Loom exhaustive model of the reduced three-thread interleaving between dispatch admission, transport completion, and revoke. It checks the single-winner ordering contract across the model's explored schedules. This model is deliberately small and is not a proof of the full production implementation or of network behavior. The ordinary threaded test exercises the production gate implementation; Loom exercises the reduced transition model.

The current PR already includes a reduced three-thread Loom model alongside the production-gate threaded race test. Loom exhaustively permutes small concurrent executions under its modeled memory model. Shuttle is a useful complementary randomized scheduler: it scales to larger tests and records replayable schedules, but it explicitly does not offer the exhaustive/sound guarantee of Loom. FoundationDB demonstrates the next step at system scale: deterministic virtual-time simulation of a whole cluster with injectable network, disk and machine failures. Jepsen provides the complementary black-box method: run real distributed binaries under nemesis faults, record invocation/completion histories, and check those histories against a consistency model.

The larger qualification should use three distinct layers:

1. **Loom** for exhaustive small-state synchronization models and minimal counterexamples.
2. **Shuttle-style controlled randomized scheduling** for larger interleavings, recording the scheduler seed/schedule so failures replay deterministically. Randomized exploration finds bugs but is not exhaustive.
3. **Jepsen-style black-box history checking** against live multi-process Xenia sessions with packet loss, partitions, delayed/reordered frames, process kills, clock skew and restart. Record invocation/completion histories and check that the observed history conforms to the dispatch/revocation state machine.

The long-term ambition is a FoundationDB-style deterministic simulator with injectable network, disk, clock and process-failure interfaces. That is not implemented by this PR. Model-only, randomized, and live multi-process results must be reported separately.

## Adapter sequence for live Xenia senders

The intended adapter sequence for a host-to-viewer frame, audio, telemetry, clipboard disclosure, or file chunk is:

1. Independently check the exact M1 permission, current authority/rekey epoch, scope, freshness, and payload/resource policy.
2. Allocate a strictly increasing per-session operation sequence. Persist its high-water mark in the durable operation WAL and never reset it across process restart, rekey, or regrant. Restore the high-water mark only from a complete verified journal projection; the projection’s local hash-chain head is not by itself an external anti-rollback witness.
3. Create one caller-generated 128-bit OperationId using a cryptographically secure random source, bind it to the exact payload-free OperationContext, and persist it with `DurableOperationEvidenceJournal::admit`. The WAL is the identity authority after that point: never regenerate, derive, or translate a replacement ID on retry/reconnect.
4. Mint `journal.verified_admission(operation_id)` and pass that opaque token plus the same mutable journal into `gate.prepare_after_verified_admission(&mut journal, token)`. The journal revalidates the exact Admitted snapshot and admission event; the gate and journal reserve the ID for one gate.
5. Persist `EffectAttempted` and sync it before dispatch.

6. Call begin_dispatch immediately before invoking the concrete transport future. If revoke won first, record a definitive NotDispatched terminal event; if begin_dispatch won first, the operation is logically admitted before revoke.
7. Invoke and await the carrier send without holding the gate mutex.
8. On complete transport API success, append TransportAccepted. Do not append PeerObserved unless the protocol carries an authenticated receipt from the receiver.
9. On write error, timeout, task abort, or future drop, append UNKNOWN. Do not automatically replay the logical operation.
10. Reconcile only against an independently authenticated receipt bound to the exact operation ID, session, epoch and context digest.

There is a deliberate conservative case: the WAL may contain EffectAttempted even if revocation wins between the durable append and begin_dispatch. In that case no transport send is admitted; the caller records NotDispatched. A crash before that terminal record recovers to UNKNOWN, which is safe but may require operator/observer reconciliation. The alternative ordering—begin_dispatch before durable EffectAttempted—would create a gap where a crash can lose evidence of an admitted send, and is therefore not acceptable for the durable integration.

## Layer-specific semantics

| Layer | Positive evidence | What it does not prove |
|---|---|---|
| Input injector | Local platform injector accepted the event batch | Target application consumed it |
| Host clipboard read | Local get_text returned | Clipboard text was sent to peer |
| Host clipboard write | Local set_text returned | Another application read the new value |
| Transport send | Local carrier accepted the complete envelope | Peer received or processed it |
| File receiver | Authenticated receiver verifies full digest and publishes | Sender knows this unless a receipt returns |
| Video/audio | Receiver-specific authenticated receipt, if added | Decode, render, playback, or photons without those observers |

Do not persist raw keystrokes, clipboard text, media payloads, file bytes, secrets, bearer tokens, or socket payloads in this journal. Use bounded labels and context digests.

## Relationship to industry systems

This work complements existing infrastructure rather than replacing it:

- Kafka documents at-most-once, at-least-once and exactly-once semantics while warning that guarantees depend on the producer/consumer and storage boundaries. Xenia must similarly name each evidence boundary rather than claim universal exactly-once behavior.
- Temporal explicitly treats Activities as at-least-once and recommends idempotency because a worker can complete an external call and crash before reporting completion; the external service must enforce an idempotency key. Xenia adopts the same stable-owner-key principle where the effect owner supports durable dedupe, but keeps ambiguous outcomes UNKNOWN and blocks automatic replay when the OS/transport owner cannot prove idempotency or provide reconciliation.
- RabbitMQ publisher confirms tell a publisher when the broker has accepted a message; consumer acknowledgements are a distinct processing boundary. Xenia should retain this distinction between TransportAccepted and PeerObserved.
- NATS JetStream adds persistence and replay to Core NATS delivery. Xenia's operation journal is not a message broker; it carries operation identity and effect-stage evidence across Xenia's authorization/revocation lifecycle.
- PostgreSQL WAL durability depends on write-ahead logging, fsync and synchronous_commit policy. Xenia must measure durable append/sync separately from in-memory admission latency and record the selected durability level.
- TUF requires persisted version/freshness metadata to detect rollback and freeze attacks. Xenia's hash chain likewise needs an independently protected head checkpoint to detect deletion of a complete valid suffix or restoration of an old valid journal.

Primary references:
- Kafka design and message-delivery semantics: https://kafka.apache.org/design/
- Temporal Activity idempotency and worker-crash retry semantics: https://docs.temporal.io/develop/python/best-practices/error-handling
- Temporal Activity execution and idempotency keys: https://docs.temporal.io/activity-definition
- RabbitMQ publisher confirms and consumer acknowledgements: https://www.rabbitmq.com/docs/confirms
- NATS JetStream: https://docs.nats.io/concepts/jetstream
- PostgreSQL 18 WAL settings: https://www.postgresql.org/docs/18/runtime-config-wal.html
- TUF current specification: https://theupdateframework.github.io/specification/latest/
- NIST SP 800-193 resiliency principles: https://csrc.nist.gov/pubs/sp/800/193/final
- Loom concurrency model checker: https://docs.rs/loom/latest/loom/
- Shuttle randomized concurrency testing and replay: https://docs.rs/shuttle/latest/shuttle/
- FoundationDB simulation/testing approach: https://github.com/apple/foundationdb/blob/main/documentation/sphinx/source/testing.rst
- Jepsen analyses and history-checking methods: https://jepsen.io/analyses

## Benchmark programme

See benchmarks/async-effect-dispatch-v0.1.json. Its status is preregistered_unmeasured.

The primary comparisons must run on identical hardware, toolchain, OS, payload sizes and failure schedules:

- No-gate direct transport baseline.
- A deliberately naive Tokio mutex held over the entire send future (comparison only, not an acceptable implementation).
- prepare + begin + finish with the new state machine.

Measure p50/p95/p99/p999 admission latency, throughput, CPU cost per operation, memory per retained operation, and revoke-to-quiescence time. Exercise concurrency levels 1/8/32/128 and frame/audio/telemetry/file-chunk workloads. Run failure injection for revoke/begin races, send future drops, partial writes, task aborts, process kills between WAL stages, reconnect and duplicate operation IDs.

Provisional performance targets are not results: p50 gate transition <= 5 us, p99 <= 50 us, >= 100k in-memory transitions/s, and <= 1% of a 16.67 ms frame budget. Correctness targets are absolute: zero begin_dispatch admissions after revoke wins, zero automatic retries of UNKNOWN, zero duplicate operation admissions, and zero lost in-flight IDs in revocation receipts.

Report synthetic state-machine results separately from live carrier and crash/restart results. Never compare an in-memory model's latency against a broker's durable publisher-confirm latency as though they were equivalent workloads.

## Evidence-qualified outcome throughput

Raw operations/second rewards moving requests, including requests that time out, become UNKNOWN, or never reach their promised evidence boundary. For effect workloads, add **Tier-Qualified Outcome Throughput (TQOT)**:

```text
TQOT(tier) =
  operations reaching the evidence-complete terminal outcome required by tier
  / wall-clock seconds
```

TQOT is a future production benchmark, not a result of this in-memory gate model. Report it beside raw transport throughput, not in place of raw throughput. A workload only counts as complete when it has the evidence demanded by its declared assurance tier:

| Tier | Workload | Minimum completion evidence |
|---|---|---|
| A0 — ephemeral stream | Video/audio/telemetry | Local transport acceptance; receiver decode/playback only when actually measured |
| A1 — reversible interaction | Semantic input batches, reversible UI actions | Local effect-owner receipt; do not infer target-application consumption |
| A2 — state-changing | Clipboard mutation, file publication, session configuration | Durable admission and Attempted record, owner commit/not-committed receipt, and dedupe or reconciliation contract |
| A3 — irreversible/high-impact | Privileged or irreversible actions | A2 evidence plus independent authenticated receipt, external monotonic checkpoint, and human resolution of UNKNOWN |

For each tier, report:
- false-success rate (target 0) and duplicate-effect rate (target 0);
- UNKNOWN fraction and age distribution;
- reconciliation p95/p99;
- evidence bytes and CPU per qualified outcome;
- fsync/checkpoint latency and user-visible tail-latency overhead;
- false-positive UNKNOWN rate, so overly conservative implementations are visible rather than being rewarded for blocking everything.

Compare only matched effect-owner boundaries and assurance tiers. Never compare simulated transitions/second to production TQOT, or A3 witnessed effects to A0 lossy frame throughput. This changes the optimization objective from request throughput to safely evidenced useful outcomes without hiding raw latency or resource cost.


## Crash recovery: unattempted is not UNKNOWN

A recovered operation can be in two materially different states:

- Admitted, not Attempted: the WAL proves the dispatch protocol never crossed its durable attempt barrier. This operation may be resumed only with the exact same operation ID, sequence, session, lane, direction and context, and only after the caller revalidates the exact current authority epoch. A stale-epoch admission is rejected and must be terminalized by the WAL owner; it is never replayed under a new ID.
- Attempted, no durable owner result: this is UNKNOWN. It blocks new mutations until independent reconciliation establishes the outcome. A timeout, task cancellation or restart does not turn it into a known non-dispatch.

The gate recovery projection now carries both classes. RecoveredUnattemptedDispatch restores an idempotent re-admission slot for the original operation identity. It does not allocate a new sequence. Revocation discards recovered-but-not-started admissions, while UNKNOWN continues to dominate and block all new mutations. The projection must come from a complete, verified WAL replay; omitting an admitted operation can still leave its durable sequence consumed and orphaned.

The required WAL/transport order is:

1. Persist AuthorizationAdmitted.
2. Prepare the one-shot dispatch permit.
3. Persist EffectAttempted and sync it.
4. Call begin_dispatch immediately before invoking the transport future.
5. Await without holding the gate mutex.
6. Persist the transport-owner result; if ambiguous, persist UNKNOWN or recover it as UNKNOWN.

This order deliberately prefers a conservative false-positive UNKNOWN if a crash occurs after the durable attempt marker but before the transport future is invoked. It never prefers a duplicate external effect. If revocation wins between the attempt marker and begin_dispatch, no send occurs; the caller must persist a definitive not-committed result from the dispatch gate rejection path.

The extended conformance cases are AED-024 through AED-028 in the benchmark manifest. They are preregistered, not measurements.

## Canonical identity integration with the durable WAL

The operation evidence WAL owns the canonical 16-byte `OperationId`. The dispatch gate must never derive a second ID from the same session/epoch/lane/sequence/context tuple and then assume it is the same identity.

The composition branch introduces two opaque, non-deserializable values minted by the journal only after local hash-chain verification:

- `VerifiedAdmittedOperation`: minted only while the exact WAL snapshot is still `Admitted`. The gate consumes it and copies the same `OperationId` newtype into its request and receipts. It checks current session and authority epoch before preparing the one-shot permit.
- `VerifiedOperationJournalProjection`: minted only from a complete verified journal replay. It contains all snapshots, the event chain and the WAL head. Production restore projects every `Admitted` operation to recovered-unattempted, `Attempted`/`Unknown` to UNKNOWN, and terminal states to sequence high-water only. No identity is translated or re-created.

The raw `DispatchRequest` prepare and manually constructed recovery projection are now test-only APIs. Production code must use `prepare_after_verified_admission` and `restore_from_verified_projection`. The gate still does not authorize: callers must perform fresh consent/authority/policy/resource checks, and exact authority epoch equality is enforced by the gate. Before preparing, the gate asks the same live journal to revalidate the capability: the complete current snapshot must still equal the minted Admitted snapshot, and the original AuthorizationAdmitted event sequence/hash/context must still be present. A token minted before the WAL advances to Attempted/UNKNOWN is therefore unusable; unrelated journal appends do not invalidate it. Separately minted capabilities for one still-Admitted operation still cannot create two permits because the gate's one-shot table is keyed by the canonical OperationId. The local WAL head is not an external anti-rollback witness.

### Open-writer binding and pre-attempt cancellation

Each journal open creates a random, process-local 128-bit writer-instance ID. It is included in the opaque admission capability and complete recovery projection, then carried privately by the dispatch request and gate. The WAL passed to prepare, Attempted and outcome persistence must be the same open writer instance. A second open or byte-for-byte copied journal has a different ID and cannot replace it. Reopening after process restart creates a new writer ID and requires a fresh verified projection and gate. This is a handle-binding safeguard, not an external signature or rollback anchor.

A permit that is intentionally cancelled before Attempted must be cancelled with `cancel_prepared_with_wal`. That operation releases the journal's in-process capability reservation and returns the exact operation record to `RecoveredNotAttempted`; it does not allocate a new ID or sequence. If Attempted append fails before any bytes are written and the journal remains healthy, the start method releases the reservation and returns the same permit slot to `RecoveredNotAttempted`. If append/sync may have mutated durable state, the writer is poisoned and the gate fails closed until WAL reopen/recovery. Dropping a permit without the WAL-backed cancellation API deliberately leaves the reservation consumed until reopen, rather than silently making it reusable.

If a NotCommitted compensation after durable Attempted fails, the gate enters a terminal `FailedClosed` phase. The failed gate cannot admit new operations or be reactivated in place; the caller must reopen and verify the WAL, which will conservatively recover any unresolved Attempted record as UNKNOWN. This remains true even if the immediate gate rejection was caused by revocation and no transport bytes were sent.

The durable dispatch API now enforces the complete local A2 ordering boundary:

1. `prepare_after_verified_admission(&mut journal, token)` revalidates and consumes the same WAL-backed OperationId.
2. `begin_dispatch_after_durable_attempt` checks the permit belongs to this gate and checks the exact WAL row (OperationId, operation sequence, session, lane, direction, authority epoch and context digest) while it is still Admitted.
3. Only after that binding check does it append and sync `EffectAttempted`.
4. It then takes the local `begin_dispatch` linearization point immediately before the transport future is invoked.
5. If revoke/gate rejection wins after Attempted sync, the API durably records `NotCommitted` before returning. If that compensating write fails, the journal is not safe for further mutations.
6. A dispatched guard must persist its terminal owner result before retiring the in-memory in-flight barrier:
   - `accepted_by_transport_with_wal` is valid only when the transport adapter itself is the operation's declared owner and local API acceptance is its defined commit point. The WAL `Committed` event then proves only that local boundary, never peer receipt or application processing.
   - `not_committed_with_wal` requires definitive owner proof that the local commit point was not crossed.
   - `mark_unknown_with_wal` persists ambiguity. On WAL write failure, dropping the unresolved guard leaves the in-memory gate UNKNOWN; reopening an Attempted-only WAL also recovers UNKNOWN.
7. Raw `begin_dispatch`, raw accepted/unknown guard resolution and `TransportDispatchGate::new` are test-only APIs. Production code must use the WAL-backed start/outcome methods.

The gate never holds its mutex across network I/O or `.await`. The WAL sync is before the transport call and terminal outcome sync is after the local owner result. A crash after Attempted and before durable outcome intentionally recovers UNKNOWN. This remains separate from peer-receipt and application-observation claims.

The canonical identity contract is tracked by #556; startup and live effect-owner integration remain under #554/#545. This branch composes the source APIs and tests; it does not claim live Xenia senders are already wired.

## Next integration gates

1. Add a durable operation-event writer with admission/attempt fsync before transport dispatch.
2. Bind the live Xenia senders to stable per-lane operation IDs and the new gate.
3. Add receiver-side authenticated observations only where the protocol actually provides them.
4. Persist and externally anchor the journal head; reject rollback and stale snapshots.
5. Add crash/restart integration tests around every WAL stage.
6. Run the preregistered baseline matrix and publish raw samples, exact commits and environment receipts.
