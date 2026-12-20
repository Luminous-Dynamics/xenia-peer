# Xenia A3 externally anchored Attempted capability v0.1

Status: reference API / research implementation on the #552 witness branch; not a production witness deployment and not yet connected to live M1 effect owners.

Related work:
- #545 — live effect-owner receipts
- #547 — durable operation WAL
- #552 — independent journal-head witness/CAS
- #556 / draft PR #560 — canonical WAL OperationId through dispatch
- #557 / #558 — deterministic fault model
- #561 — A3 anchored Attempted owner gate

## 1. Core design change

For high-impact (A3) operations, “the Attempted record is locally fsynced” is not enough when the threat model includes an attacker who can replace or roll back the WAL file. The operation must not cross the protected owner boundary until the exact WAL prefix containing its Attempted event has been accepted by an independent monotonic witness.

This separates three claims:

1. **Attempt declared:** the WAL durably records `EffectAttempted` for the canonical `OperationId`.
2. **Attempt record rollback-anchored:** an independently administered witness accepted a monotonic CAS checkpoint whose WAL prefix includes that exact Attempted event.
3. **Effect outcome:** the actual effect owner independently reports Committed, NotCommitted, or Unknown.

The witness establishes claim 2 only. It cannot prove that the external effect occurred, committed, or was observed. It also does not serialize revocation against the actual owner commit; the owner must enforce the exact authority epoch at its own linearization point.

## 2. Flow

```text
Authorize exact A3 scope/authority/consent
  -> WAL admit(OperationId, OperationContext); sync
  -> prepare one-shot dispatch/effect permit
  -> WAL mark_attempted(OperationId); sync
  -> witness CAS(exact new WAL head, expected generation)
  -> VerifiedAttemptedOperation (opaque, move-only)
  -> revalidate witness + exact Attempted event immediately before owner boundary
  -> move-only A3EffectOwnerPermit
  -> effect owner invoked once
  -> owner receipt: Committed | NotCommitted | Unknown
  -> persist owner receipt; reconcile UNKNOWN independently
  -> anchor receipt/outcome before A3 evidence-complete export
```

Any failure before the owner invocation blocks the effect. The safe result is a rejected invocation or conservative UNKNOWN, never an automatic retry.

## 3. New API in the reference branch

### `verify_journal_head_capability`

Checks the local journal against the independent witness and returns an opaque `VerifiedJournalHeadAnchor`. Missing witness state may initialize only an empty genesis journal. A non-empty unanchored WAL is never silently trusted.

### `anchor_attempted_operation`

Requires:
- a healthy, fully verified local operation chain;
- the exact operation snapshot is currently `Attempted`;
- an `EffectAttempted` event exists for that canonical OperationId;
- event sequence, operation sequence, context digest and evidence digest remain tied to the snapshot;
- the local WAL extends the current witness prefix;
- the expected witness generation is current;
- CAS stores the exact current WAL head and increments witness generation.

Only after successful CAS does the journal reserve one process-local capability for the OperationId and return a non-Clone, non-serializable `VerifiedAttemptedOperation`.

### `validate_attempted_operation`

Immediately before the owner gate:
- verifies the operation chain again;
- verifies the one-shot reservation;
- confirms the local WAL still includes the capability's anchored prefix;
- loads the live independent witness again;
- requires its generation/head to be at least as new as the capability checkpoint and to remain a verified prefix of the current WAL;
- confirms the operation remains exactly in Attempted state;
- compares the original Attempted event sequence/hash/evidence digest/context.

A later unrelated WAL append is permitted only when the witness and local WAL still share exact prefix continuity. The current witness generation must be greater than the capability's generation, or exactly the same checkpoint; the same generation may never name a different head. An expired, rolled-back, forked, same-generation-equivocating or unavailable witness fails closed.

### `invoke_a3_effect_once` and `A3EffectOwner`

The invocation wrapper consumes the move-only `VerifiedAttemptedOperation`, revalidates the live witness, constructs a move-only `A3EffectOwnerPermit`, and passes it by value to the effect-owner adapter's `invoke_once` method.

The type boundary prevents the same capability value from being cloned and reused by ordinary safe Rust code. It does not make an untrusted owner implementation truthful: the real OS/database/device owner still needs a durable idempotency/deduplication contract and its own receipt.

An owner error is not automatically NotCommitted. Unless the owner proves no commit occurred, the caller must persist UNKNOWN and reconcile; no automatic retry.

## 4. Crash and recovery semantics

| Crash point | Recovery interpretation | May an owner call be issued? |
|---|---|---|
| Before WAL admission sync | No admitted operation | No |
| After admission sync, before Attempted | Recovered unattempted; revalidate exact authority epoch | Only under the ordinary A2/A3 policy after a fresh attempt protocol |
| After Attempted sync, before witness CAS | Local unanchored suffix; no A3 capability | No |
| After witness CAS, before capability reaches caller | WAL opens with interrupted Attempted -> UNKNOWN; anchor remains | No new attempt; reconcile |
| After capability minted, before owner call | On restart Attempted -> UNKNOWN; process-local capability is gone | No auto retry |
| After owner invocation, before receipt is persisted | Attempted/UNKNOWN remains; external effect may have happened | No auto retry; reconcile |
| After owner receipt persisted, before outcome checkpoint | Local suffix remains unanchored for A3 export | No evidence-complete A3 claim |
| After owner receipt checkpoint | Owner outcome is rollback-anchored | Only claims supported by the owner receipt |

A crash after witness CAS but before owner invocation creates a false-positive UNKNOWN. That is deliberately preferable to allowing a duplicate irreversible effect.

## 5. Assurance tiers

- **A0 — ephemeral streams:** no per-frame fsync/witness CAS. Measure transport acceptance, loss, age and receiver decode/playback only when actually observed.
- **A1 — reversible interactions:** bounded/durable policy as required by the owner; local owner receipt, not inferred app consumption.
- **A2 — state-changing effects:** durable admission and Attempted sync before invoking owner; durable owner receipt/idempotency or reconciliation. External witnessing is policy-driven.
- **A3 — irreversible/high-impact:** independent witness CAS of Attempted before owner call, live witness revalidation at the boundary, durable owner result, independent reconciliation for UNKNOWN and human resolution where required.

The tier is fixed by policy and committed to the payload-free OperationContext. Callers cannot select a weaker tier at dispatch time.

## 6. Failure and trust assumptions

The witness is required to be a separate failure/security domain: remote service, HSM-backed monotonic store, TPM-backed policy service or a separately administered control plane. A second file on the same disk, or a database exposed to the same WAL file administrator, is not an independent anchor.

The interface requires:
- authenticated writers;
- durable atomic compare-and-swap on a monotonic generation;
- session/domain separation;
- monitored availability and explicit unavailability behavior;
- audit/recovery for administrative rollback and key rotation.

The in-memory `MemoryJournalHeadWitness` is test-only. No production remote/HSM/TPM witness backend is implemented by this work.

## 7. Benchmark and qualification

The manifest `benchmarks/journal-head-anchor-v0.1.json` now includes JHA-022..030 and remains `preregistered_unmeasured`.

Measure:
- Attempted WAL sync p50/p95/p99/p999;
- external witness CAS and immediate pre-owner revalidation p50/p95/p99/p999;
- A3 owner gate overhead;
- A3 TQOT (evidence-complete owner outcomes/s) beside raw operation throughput;
- false-success and duplicate owner invocation rates (both target zero);
- UNKNOWN fraction/age and reconciliation latency;
- witness unavailable/conflict/rollback/fork failure counts;
- evidence bytes and CPU per qualified outcome.

Run matched A2 local-WAL and A3 external-witness controls on the same hardware, toolchain and witness backend. Do not compare A3 witness-confirmed effects against A0 frame throughput. No latency target is credible before a real witness backend and raw samples exist.

## 8. Explicit non-claims

This reference API does not prove the external effect occurred; does not supply a production independent witness; does not implement the live input/clipboard/file/system-command owners; does not create a signed owner receipt; does not claim exactly-once effects; and does not prove application observation. It only composes durable Attempted evidence with the independent head-witness contract so A3 callers can require an anchored, single-use capability before invoking an owner.


Additional witness-generation qualification: a later valid CAS generation may extend the original Attempted checkpoint without invalidating the token, provided the same current local WAL contains the exact prefix. The same generation must still resolve to the byte-identical checkpoint; a different head at the same generation is witness equivocation and is rejected.


### Revocation race

Witnessing the Attempted event is not a revocation lock. If authority is revoked after Attempted is anchored but before the actual owner commit, the owner adapter must compare the permit's exact authority epoch against the live authority epoch and serialize that check with its own commit linearization point. The reference tests include a revoke-after-anchor negative control; stale authority must result in zero owner commits.
