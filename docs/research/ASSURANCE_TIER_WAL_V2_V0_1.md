# Canonical operation assurance tier and WAL v2 migration, v0.1

Status: protocol/schema research, no WAL source migration is implemented in this branch.
Related issue: [#563](https://github.com/Luminous-Dynamics/xenia-peer/issues/563).

## 1. Decision

Make the assurance tier a canonical, typed property of every *new* protected operation, but do not let an API caller choose it. The trusted policy decision assigns the tier from operation class, resource scope, authority, consent and impact. The admitted operation context carries that policy-assigned tier, and the policy digest commits to the same value.

The four tiers are intentionally not “turn every control up to maximum”:

- A0: ephemeral streams.
- A1: reversible interactions.
- A2: state-changing effects.
- A3: irreversible/high-impact effects with independent Attempted anchoring.

A higher tier may require stronger evidence and therefore lower TQOT. That is the design, not a throughput defect. The system must report evidence-qualified outcomes separately from raw transport request rate.

## 2. Proposed type and canonical encoding

Candidate Rust type:

```rust
#[repr(u8)]
pub enum AssuranceTier {
    A0EphemeralStream = 0x10,
    A1ReversibleInteraction = 0x11,
    A2StateChanging = 0x12,
    A3IrreversibleHighImpact = 0x13,
    LegacyUnclassified = 0xFF,
}
```

The stable discriminants are part of the WAL v2 canonical encoding. Do not serialize compiler enum layout or rely on bincode defaults as the normative representation.

`LegacyUnclassified` is a replay/migration state only. New admissions MUST reject it. It is not “A0 by default” and cannot acquire mutation capability without an explicit policy re-admission or authenticated migration attestation.

The trusted policy interface returns a structured decision:

```text
PolicyDecision {
  assurance_tier,
  exact_lane,
  direction,
  resource_scope_digest,
  consent_reference_digest,
  authority_epoch,
  policy_digest,
  decision_evidence_digest
}
```

The caller submits the operation request; the policy engine assigns the tier. The resulting canonical OperationContext includes the typed tier, and the context digest includes its stable one-byte discriminant. The policy digest MUST bind the same tier, policy version and exact scope. Any mismatch fails closed.

## 3. Tier contract

| Tier | Operation class | Required pre-owner evidence | Completion claim |
|---|---|---|---|
| A0 | Video/audio/telemetry stream samples | Authenticated session and bounded sequence/age/loss accounting; no per-sample WAL fsync or witness CAS | Local transport acceptance; receiver decode/render/playback only when measured |
| A1 | Reversible user interaction | Permission/consent admission, bounded owner call and honest local owner receipt | Local API acceptance only; no inferred target-application consumption |
| A2 | State-changing effect | Durable admission and Attempted sync, stable owner idempotency key or reconciliation contract | Owner-issued Committed/NotCommitted/Unknown receipt |
| A3 | Irreversible/high-impact effect | A2 plus independent witness CAS of the exact Attempted WAL prefix and live witness revalidation at owner boundary | Owner receipt; independent observation and outcome checkpoint remain separate |

The tier is fixed by policy before the operation is admitted. The effect owner may reject an operation or report UNKNOWN; it may not unilaterally lower the tier.

## 4. WAL v2 schema strategy

Do not add a field to the v1 bincode struct and continue to claim schema version 1. That would make old/new decoders ambiguous and could reinterpret context digests.

Use an explicit versioned envelope:

```text
WalFileHeader {
  magic,
  schema_version,
  session_fingerprint,
  clock_domain,
  migration_parent: Option<LegacyWalAnchor>,
}
```

WAL v2 records contain the stable tier byte in the canonical OperationContext encoding and its domain-separated context digest. Event hashes bind schema version and context version.

### v1 -> v2 migration rules

A v1 record contains no explicit assurance tier. It MUST NOT be silently mapped to A0 or A1.

Recommended migration is copy-forward, not in-place mutation:

1. Fully verify the original v1 WAL and its independent witness checkpoint, if available.
2. Preserve the original file and its exact head as immutable migration parent evidence.
3. Create a v2 WAL with a fresh v2 genesis and a migration event binding the v1 schema, exact v1 head, session fingerprint, clock domain and migration signer/authority.
4. Copy legacy operation identities and outcomes as historical records with tier `LegacyUnclassified`; preserve original OperationIds and mark them non-dispatchable.
5. Preserve UNKNOWN as UNKNOWN. Never reclassify an interrupted v1 Attempted operation as retryable.
6. New operations use v2 context encoding and receive new canonical OperationIds from the trusted admission path.
7. To resume a legacy unclassified operation, require fresh authorization and policy evaluation, a new v2 admission, and an explicit reconciliation result for any old UNKNOWN. Never rewrite the old OperationId/context in place.
8. Independently anchor the v2 migration event and new v2 head before v2 mutation capability is enabled.

If no trustworthy v1 head checkpoint exists, migration cannot claim protection from a previously truncated v1 suffix. Require an explicit administrative bootstrap/attestation and keep the legacy journal untrusted for rollback-sensitive operations until then.

## 5. Anti-downgrade invariants

- A0/A1/A2/A3 are assigned by trusted policy, never by the request caller.
- The canonical context digest includes the tier discriminant.
- The policy digest commits to tier, policy version and exact lane/resource/authority scope.
- Admission token carries the tier; dispatch gate checks exact equality with the WAL snapshot.
- Owner adapters cannot request a lower tier for the same OperationId.
- An unknown or missing tier is LegacyUnclassified and is not mutation-capable.
- Tier change after admission creates a new operation with a new OperationId; it does not rewrite history.
- Recovery projections preserve the exact tier and policy digest.
- Migration never fabricates a tier for old v1 operations.
- Any context/tier/policy mismatch fails closed before owner invocation.

## 6. Composition with existing work

- #547: WAL v1 source and sync ordering.
- #552: independent witness checkpoint.
- #556 / #560: single canonical OperationId across WAL and dispatch.
- #561 / #562: A3 anchored Attempted gate.
- #545: live M1 effect-owner integration.
- #557 / #558: deterministic fault model.

The existing `policy_digest` is still valuable, but it does not eliminate the value of a typed, canonical tier in the operation context. The digest is opaque; independent replay/export tools need to be able to inspect the declared tier without inventing a policy interpretation.

## 7. Benchmarks

The paired manifest `benchmarks/assurance-tier-wal-v2-v0.1.json` is preregistered and unmeasured.

Report by tier and operation class:
- TQOT (evidence-complete outcomes/s) beside raw throughput;
- admission and owner completion p50/p95/p99/p999;
- local WAL append/fsync and A3 witness CAS/revalidation latency;
- CPU, bytes and memory per qualified outcome;
- false-success count and duplicate-effect count (both target zero);
- UNKNOWN rate, age distribution and reconciliation p95/p99;
- user-visible tail-latency impact on A0/A1;
- legacy-v1 migration time, bytes copied, verification time, and any untrusted prefix count.

Matched baseline arms:
- A0 transport-only with decode/render measurement separated;
- A1 local owner receipt;
- A2 WAL admission/Attempted + idempotent owner;
- A3 same A2 operation + remote witness Attempted CAS + live revalidation;
- v1 legacy-unclassified negative control;
- malicious downgrade mutant A3 -> A2/A1/A0.

Do not compare A3 remote-witness TQOT to A0 frame throughput as if they shared semantics. No universal latency target is set before a real witness backend and reproducible baseline exist.

## 8. Claim boundary

A typed tier is a contract, not a proof that the selected tier is correct. The policy engine, resource classification, consent and delegated authority must be independently verified. A3 witness continuity still does not prove owner truth; effect-owner receipts and independent observations remain separate. No SOTA or production-security claim follows from this schema proposal alone.
