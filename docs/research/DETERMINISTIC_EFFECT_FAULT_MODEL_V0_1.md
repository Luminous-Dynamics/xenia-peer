# Deterministic effect-lifecycle fault model v0.1

**Status:** preregistered model-only tranche; not production qualification.

**Issue:** [#557](https://github.com/Luminous-Dynamics/xenia-peer/issues/557)

## Why this work exists

Xenia's critical correctness property is not merely that a packet was sent or a function returned success. It is that one authorized operation has one stable identity and a defensible sequence of evidence from admission through effect execution, receipt, observation and reconciliation.

The failure cases are schedule-dependent: revoke can race dispatch admission; a process can stop between a durable attempt marker and the actual transport call; a transport future can be cancelled after a partial write; and a process can die after an owner accepted an effect but before the receipt is durably recorded. Ordinary unit tests rarely explore all meaningful orderings, while wall-clock stress tests can produce failures that are difficult to replay.

This tranche adds a small Rust-only reference model with a deterministic scheduler. It intentionally starts below the production integration boundary.

## What the first executable tranche covers

The test file is at:

- `crates/xenia-peer-core/tests/deterministic_fault_sim.rs`

It models the minimum stage distinctions:

```text
Admitted
  -> Attempted
  -> InFlight
  -> TransportAccepted
  -> PeerReceived
  -> ApplicationObserved

Attempted without a durable owner result
  -> Unknown

Attempted + revoke wins before begin_dispatch
  -> NotCommitted
```

The test scheduler orders events by (virtual_tick, insertion_ordinal). Two events at the same tick therefore have an explicit, replayable order. A seed selects among a small number of fixed branch outcomes. The test campaign runs 1,024 seeds and repeats each seed to assert exact trace and final-state equality; this is a replay campaign, not 1,024 unique interleavings.

**Schedule-diversity calibration:** reproducing the exact xorshift64* seed-selection logic over seeds 0..1023 yields five distinct event-schedule shapes: 512 revoke-first; 256 begin-dispatch then owner-UNKNOWN; 128 owner-accepted without peer receipt; 64 peer-receipt without application observation; and 64 peer-receipt with application observation. Thus the existing campaign provides repeated deterministic coverage of five templates and both sides of the critical revoke/dispatch ordering. It does not yet enumerate the full legal partial-order space, vary multiple concurrent operations, or systematically place a crash at every event/I/O cut point. The seed count must not be reported as the number of unique schedules.

A replay or lifecycle invariant failure includes a compact line-oriented artifact with the CI commit SHA (GITHUB_SHA, or XENIA_TEST_COMMIT for local replay), seed, initial state, operation ID, context digest, ordered events, first violated invariant and final state.

The model makes three important boundaries explicit:

1. **Admission is not attempt.** A durable admission that never reached the attempt barrier can be resumed only with the same operation ID, authority epoch and context.
2. **Attempt is not proof of dispatch.** Recovery of an Attempted operation without a durable owner outcome is conservatively UNKNOWN, even when the crash could have happened just before the network call.
3. **Transport acceptance is not remote observation.** TransportAccepted, PeerReceived and ApplicationObserved are separate states. No layer may silently promote one into another.

The effect-invocation counter belongs to the external test oracle and survives simulated process restart. It is therefore capable of detecting a duplicate invocation even when the simulated process loses all volatile state.

### Schedule-diversity limit and next expansion

The five-template limit is acceptable for v0.1's narrow smoke/reference purpose, but it is not the end-state fault campaign. The next scheduler increment should generate legal event partial orders subject to explicit happens-before constraints, then apply partial-order reduction only when independence is demonstrated. It should vary at least two operations sharing a session/authority epoch, duplicate and delayed receipts, revocation around each admission/attempt/dispatch boundary, and crashes before/after every durable append, sync, owner call and receipt. Each trace should have a canonical schedule hash and report distinct schedules, transition/pairwise-order coverage, crash-cut coverage, state coverage and mutation kills. A large seed count without schedule novelty or measured coverage is not a substitute for these metrics.

## What is deliberately not claimed

This is a **reference model**, not a production adapter. It does not exercise the live dispatch gate, WAL writer, actual fsync, QUIC/TCP, the host OS, process termination, filesystem damage, VM rollback, Mycelix witnesses or cross-peer observation. It does not establish production throughput or tail latency. A green test of this file will qualify only this small model and its deterministic replay properties.

The first lifecycle model uses atomic record application, and the added test-only storage fault model now separates pending appends from durable records. It exercises append failure, sync failure before durability, sync error after a record may have become durable, and a torn/corrupt tail that must fail closed. This still does not model real fsync or block-device guarantees. The next storage tranche must add bounded prefix truncation, journal fork/rollback and independent witness-CAS outcomes. The next transport tranche must model partial writes, zero writes, timeout, cancellation and task abort, then compare those results with real carrier tests.

## Preregistered campaign

See [the machine-readable benchmark manifest](../../benchmarks/deterministic-effect-lifecycle-v0.1.json).

The initial campaign covers:

- crash after admission but before attempt;
- crash after attempt but before owner outcome;
- crash after durable owner acceptance but before peer receipt;
- crash after peer receipt but before application observation;
- crash after application observation;
- retry of UNKNOWN;
- both revoke/begin-dispatch orders;
- an already admitted in-flight operation resolving after revocation;
- transport acceptance without peer receipt;
- peer receipt without application observation;
- stable ID with identical versus conflicting context;
- exact replay of every seeded trace;
- WAL append failure, sync-before-commit failure and sync-after-commit ambiguity;
- torn/corrupt journal-tail rejection;
- writer-instance substitution, explicit pre-attempt cancellation, and failed NotCommitted compensation.

The model metrics are schedules executed, unique transition edges, time to replay a known counterexample, first violated invariant and model CPU time. These are not production performance metrics. Simulated operations per second must never be compared against Kafka, Temporal, PostgreSQL, QUIC or real effect-owner throughput.

For later production comparisons, add an outcome-oriented metric rather than optimizing raw request throughput alone:

```
Tier-Qualified Outcome Throughput (TQOT)
  = operations reaching the declared evidence-complete terminal outcome
    / wall-clock time
```

A success counts only when the evidence required by that operation's assurance tier exists. For example, local transport acceptance cannot count as peer receipt; peer receipt cannot count as application observation; and a high-impact action requiring an independent checkpoint is not complete merely because its local owner returned success. Report TQOT beside raw transport throughput, not instead of it. Also report false-success rate (target zero), duplicate-effect rate (target zero), UNKNOWN fraction, UNKNOWN age distribution, reconciliation p95/p99, evidence bytes per operation, CPU per qualified outcome and durability-induced tail latency. Compare systems only on matched effect boundaries and equivalent assurance tiers.

This shifts the optimization objective from raw operations per second to useful, safely evidenced outcomes per unit of compute, energy and latency.

## Research direction and industry comparison

The design borrows specific strengths from established systems rather than claiming a new class of correctness by analogy:

- **FoundationDB** demonstrates the value of deterministic simulation across a distributed system's clocks, networks, disks and failures. Xenia should adopt the replayable-seed discipline incrementally; this first model is nowhere near FoundationDB's simulator coverage.
- **Loom and Shuttle** provide useful concurrency exploration and schedule-replay techniques for Rust. They complement, rather than replace, a virtual-time storage/network model.
- **Jepsen-style history checking** is the model for validating externally visible histories and linearization properties, especially once a real effect owner is integrated.
- **Kafka transactions** establish bounded exactly-once semantics inside a cooperating producer/broker/consumer boundary. Xenia should avoid global exactly-once language and instead make the effect owner participate in deduplication and receipts.
- **Temporal Activities** make retry and idempotency explicit. Xenia's stricter policy for irreversible operations is that unresolved UNKNOWN is not automatically retried; an idempotency key alone cannot establish whether an external effect already occurred.
- **TUF and Certificate Transparency** are useful analogies for rollback/freshness and append-only evidence. A local hash chain alone cannot prove that a valid suffix was not deleted or that an older valid snapshot was not restored; that requires an independently authenticated monotonic checkpoint.

## Recommended Rust test-tool layering

Do not try to recreate all concurrency and network machinery inside the Xenia-specific scheduler. Keep the custom oracle for Xenia lifecycle semantics, and use specialized test engines where they fit:

- **Loom** for small synchronization primitives where bounded exhaustive interleaving is feasible.
- **Shuttle 0.9.10** as a dev-only randomized concurrency lane for real gate code. Use recorded schedule replay for counterexamples. Shuttle itself describes the randomized/exhaustive trade-off; a passing randomized campaign is not a proof.
- **Tokio Turmoil 0.7.2** as a dev-only candidate for virtual hosts, time and deterministic TCP network hardship, after Xenia's transport adapter has a real injectable network boundary. Turmoil 0.7.1 added a simulated filesystem; its 0.7.2 release includes TCP flow-control and O_DIRECT alignment changes. Do not treat its filesystem model as a qualification of Xenia's actual block device or power-loss semantics.
- **Real integration/nemesis tests** for process kills, actual filesystem sync, native QUIC/TCP, VM restore, and physical effect owners.

Keep all simulation crates in dev-dependencies and a separate CI lane. The production path remains the current Rust/Tokio/filesystem implementation. The smallest domain-specific model should stay dependency-light and independently understandable.

References:

- FoundationDB simulation testing: https://github.com/apple/foundationdb/blob/main/documentation/sphinx/source/testing.rst
- Loom: https://docs.rs/loom/latest/loom/
- Shuttle 0.9.10: https://docs.rs/shuttle/latest/shuttle/
- Turmoil 0.7.2: https://docs.rs/turmoil/latest/turmoil/
- Turmoil 0.7.2 changelog: https://docs.rs/crate/turmoil/latest/source/CHANGELOG.md
- Tokio Turmoil announcement: https://tokio.rs/blog/2023-01-03-announcing-turmoil
- Jepsen analyses: https://jepsen.io/analyses
- Kafka design: https://kafka.apache.org/design/
- Temporal Activity idempotency: https://docs.temporal.io/activity-definition
- The Update Framework specification: https://theupdateframework.github.io/specification/latest/
- RFC 9162, Certificate Transparency v2: https://www.rfc-editor.org/rfc/rfc9162

## WAL-backed admission capability model

The deterministic reference model now also covers the opaque admission-capability contract implemented in #560:

- A capability is bound to a specific open journal-writer identity, not just session and operation bytes. A byte-identical second journal instance cannot consume it.
- An explicit pre-Attempted cancellation releases the capability reservation and returns the same operation to its unattempted state. It does not allocate a replacement OperationId or sequence.
- If the Attempted record may have become durable but the compensating NotCommitted record cannot be persisted, the gate remains failed closed and no new mutation is admitted until recovery.

These cases are DFX-032 through DFX-034. The existing A3 independent-witness cases remain DFX-026 through DFX-031. All IDs in the manifest are unique.

This model checks the intended state semantics. Production writer-ID binding, WAL sync results, and gate fail-closed behavior remain separately subject to #560 exact-head Rust/CI and later real filesystem/process-failure tests.

## A3 independent-witness effect boundary

The reference model now includes an independent A3 state machine matching the design in [issue #561](https://github.com/Luminous-Dynamics/xenia-peer/issues/561) and draft PR [#562](https://github.com/Luminous-Dynamics/xenia-peer/pull/562).

It distinguishes a locally durable `Attempted` record from an Attempted record that is included in an independently CAS-accepted journal-head checkpoint. The model rejects owner invocation when the witness is unavailable, when the attempt suffix is unanchored, or when the live witness no longer validates the capability. It treats the move-only owner permit as one-shot, and tests both crash windows: after Attempted anchoring but before the owner call, and after the owner call but before a durable owner receipt. Both recover conservatively as UNKNOWN and cannot be automatically retried.

The A3 schedules are DFX-026 through DFX-031. They are independent reference-model cases, not evidence that the production witness or owner adapter is deployed. The source-level counterpart is #562; it still needs exact-head CI and later live-owner integration.

A3 is intentionally not applied to every stream packet. The model and future benchmarks compare A0/A1/A2/A3 on matched assurance contracts. A3 must report witness CAS and revalidation latency, evidence-complete TQOT, false-success and duplicate-effect counts, UNKNOWN age and reconciliation latency. Raw operations/s remains a separate measure.

## Path to a field-leading qualification system

The paradigm shift is to evaluate Xenia as an **evidence-carrying effect execution system**, not merely as a secure remote-session stack. The product should be able to answer, for every protected action: who authorized it, which exact identity was admitted, whether the attempt barrier was durably crossed, which component actually owned the effect, what that owner can prove, what was observed remotely, what remains unknown, and which independent checkpoint prevents silent history rollback.

The next development stages are:

1. Resolve the WAL/dispatch identity mismatch in [#556](https://github.com/Luminous-Dynamics/xenia-peer/issues/556). The same canonical ID must flow unchanged through admission, WAL, dispatch, owner receipt, reconciliation and checkpoint.
2. Implement the complete verified WAL projection in [#554](https://github.com/Luminous-Dynamics/xenia-peer/issues/554). No session may become mutation-capable before recovery has accounted for every durable operation.
3. Add storage fault injection: append/sync split, torn record, sync failure, ENOSPC, process kill at each boundary, suffix truncation, rollback and stale/forked witness.
4. Add transport/effect-owner fault injection: partial and zero writes, timeout, cancellation, task abort, reconnect, duplicate request and delayed receipt.
5. Add a history oracle and mutation testing. Deliberately re-enable UNKNOWN retry, permit stale-epoch dispatch, alias IDs, skip the Attempted sync, discard a WAL suffix or promote transport acceptance to peer observation; each mutant must be detected.
6. Compare model outcomes against real multi-process, real filesystem, native transport and physical effect-owner runs. Keep each evidence class separately labelled.

The integration remains gated by #556, #554 and #545. This PR does not silently relax those dependencies.

## Acceptance boundary

A passing exact-head test suite can qualify only the model cases in this document. The full #557 acceptance still requires replay artifacts containing the exact commit SHA, seed, initial state, event schedule and first violated invariant; killing every registered mutant; and separate real filesystem, transport and effect-owner qualification.
