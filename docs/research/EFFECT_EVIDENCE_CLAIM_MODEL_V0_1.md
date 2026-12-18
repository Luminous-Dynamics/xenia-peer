# Effect-evidence claim semantics and provenance, v0.1

Status: executable research model and schema proposal. No production signer, remote verifier, or owner integration is claimed.

Tracks: [#565](https://github.com/Luminous-Dynamics/xenia-peer/issues/565). Stacked on the assurance-tier/WAL-v2 research line.

## 1. The design problem

Xenia already distinguishes lifecycle stages and is adding typed assurance tiers, durable WAL, external journal witnessing and a canonical operation identity. Those mechanisms answer whether a record was admitted, attempted, committed, observed, or included in an independently accepted journal prefix.

They do not, by themselves, answer **what a particular receipt is entitled to assert**.

A cryptographically valid signature proves that a key signed bytes. A Merkle inclusion proof proves that a leaf is included under a root. Neither fact, alone, proves that a target application processed a command or that an external effect committed. The evidence model therefore needs an explicit semantic type, issuer authority, exact operation subject, provenance graph and closed entailment rules.

The goal is not to prove arbitrary external reality. It is to make each claim's issuer, scope, provenance and semantic ceiling machine-checkable, and to fail closed whenever those checks are incomplete or contradictory.

## 2. Standards alignment without semantic overreach

The model borrows three useful structures:

- **IETF RATS (RFC 9334):** separate the entity that produces evidence from the Verifier that appraises it, and from the Relying Party that applies its own policy to the verifier's result. Xenia should preserve that separation: a WAL witness is not an effect owner; a signature verifier is not a policy engine; and an owner adapter is not an application observer.
- **in-toto Statement v1:** bind an attestation to explicit subject digests and identify the predicate's meaning with a type URI. Xenia's subject is the canonical operation plus its context, not merely an artifact name.
- **DSSE:** use a standard signature envelope / pre-authentication encoding around exact payload bytes if that packaging fits the deployment. DSSE is a signature transport, not an issuer-authority policy or evidence entailment language.
- **RFC 9162:** borrow Merkle inclusion and append-only consistency mechanics for journal-prefix evidence. The checkpoint's authenticity and what a witnessed leaf means remain separate checks.

These references define architecture or data structures. They do not specify Xenia's operation-effect semantics, and this document does not claim that simply adopting them makes a claim true.

## 3. Canonical subject: one operation, one exact context

Every claim is bound to the immutable canonical subject:

```text
ClaimSubjectV1 {
  operation_id: OperationId([u8; 16]),   // never translated
  session_fingerprint: [u8; 32],
  operation_context_digest: [u8; 32],
  policy_digest: [u8; 32],
  assurance_tier: AssuranceTierV2,
  authority_epoch: u64,
  lane: M1Permission,
  direction: OperationDirection,
  resource_scope_digest: [u8; 32],
  attempt_event_hash: Option<[u8; 32]>
}
```

The exact subject must match across claims that are being composed. A claim for a sibling operation, another context, another resource, a different policy, a different tier, or a different authority epoch cannot satisfy this operation's obligation.

The operation ID is the WAL's existing identity. This schema does not derive a second dispatch/evidence ID and does not rewrite historical IDs.

For claims before the Attempted boundary, `attempt_event_hash` is absent. Claims that describe an Attempted operation or later MUST bind the exact Attempted event hash. An A3 `AttemptIndependentlyAnchored` claim additionally binds the exact accepted witness checkpoint.

## 4. Versioned claim envelope

The proposed payload is `application/vnd.xenia.effect-claim.v1+json`. The DSSE envelope, when used, signs the exact serialized payload bytes and carries that payload type. Implementations MUST use one deterministic canonical encoding before hashing or signing; JSON object key order, whitespace, or host-language map iteration MUST NOT change the digest. A canonical CBOR profile or a rigorously specified canonical JSON profile remains to be selected before interoperable production encoding.

The payload has these logical fields:

- `schema`: fixed claim-envelope version URI.
- `claim_type`: closed registry entry.
- `subject`: exact canonical operation subject.
- `issuer`: issuer identity, key/delegation epoch, role, source component identity and version.
- `provenance`: sorted, duplicate-free parent claim digests.
- `event_reference`: optional exact WAL event or witness checkpoint reference.
- `freshness`: clock-domain identifier and monotonic sequence/ticks, wall-clock validity window, or challenge nonce according to one explicit basis.
- `evidence_digest`: digest of the payload-redacted supporting evidence bytes.
- `verifier_rule_set`: immutable version of the issuer and entailment registry used for appraisal.

No protected payload, keystroke, screen content, clipboard contents, file bytes, or secret resource identifier belongs in this envelope. Use privacy-preserving digests and scoped references.

### Freshness and clock domains

Monotonic ticks are comparable only within the same declared clock domain. Never subtract a monotonic timestamp from another host or process unless the clock-domain contract explicitly permits it. Wall-clock freshness is checked with a local skew/expiry policy. Challenge nonces require verifier-side single-use tracking. A signature timestamp alone does not establish that the underlying effect occurred at that time.

A verifier must return stale/unknown when freshness cannot be evaluated; it may not silently treat the claim as current.

## 5. Closed claim registry and issuer ceilings

The initial registry is:

| Claim type | Allowed issuer role | Minimum evidence | What it does not prove |
|---|---|---|---|
| `AuthorizationAdmitted` | `PolicyEngine` | Policy decision bound to operation subject and tier | Effect attempted or executed |
| `AttemptDurablyRecorded` | `LocalJournal` | Exact WAL Attempted event and verified local chain | External anti-rollback or owner invocation |
| `AttemptIndependentlyAnchored` | `JournalWitness` | Attempted event inclusion plus accepted monotonic checkpoint / consistency | Owner invocation, commit or observation |
| `JournalPrefixAnchored` | `JournalWitness` | Exact journal head and accepted append-only extension | Truth of any application or owner claim |
| `OwnerCommitted` | `EffectOwner` | Authenticated owner receipt tied to exact OperationId and Attempted event | Peer receipt or application observation |
| `OwnerNotCommitted` | `EffectOwner` | Authenticated definitive non-commit receipt | That a previous attempt never occurred |
| `OwnerOutcomeUnknown` | `EffectOwner` or `LocalEffectCoordinator` | Explicit ambiguity record tied to the operation | Commit or non-commit |
| `LocalTransportAccepted` | `TransportAdapter` | Transport API result and exact envelope digest | Peer receipt, decode, or application |
| `PeerReceived` | `PeerEndpoint` | Authenticated receipt from the named remote endpoint | Target application processing |
| `ApplicationObserved` | `ApplicationObserver` | Instrumented observation at the declared application boundary | Human perception, understanding or consent |
| `ReconciledCommitted` | `ReconciliationAuthority` | Independently verified evidence resolving the exact UNKNOWN operation as committed | Application observation unless separately evidenced |
| `ReconciledNotCommitted` | `ReconciliationAuthority` | Independently verified evidence resolving the exact UNKNOWN operation as not committed | Proof the original attempt did not occur |
| `ReconciledObserved` | `ReconciliationAuthority` | Independently verified evidence resolving the exact UNKNOWN operation as observed | Human perception or understanding |

Issuer role is an authorization boundary, not a caller-supplied label. A verifier resolves `issuer_id + key_id + key_epoch` against a policy-controlled trust registry and checks that the registered role is allowed for the claim type. A transport adapter cannot self-promote into a peer endpoint or effect owner. A witness can attest to a journal prefix, not to an external effect.

A production verifier also checks key validity, delegation scope, revocation, policy version, session binding, and whether the key was authorized at the claim's relevant event epoch.

## 6. Closed entailment rules

Entailment is a versioned, allow-listed relation. It is **not** a generic hierarchy of stronger-looking words.

Initial positive rules:

1. `AttemptIndependentlyAnchored(subject)` entails `AttemptDurablyRecorded(subject)` only when the claim has a verified parent/reference to the exact `AttemptDurablyRecorded` event and the witness proof includes that event in the accepted prefix.
2. `ReconciledCommitted(subject)` may satisfy the `OwnerCommitted(subject)` obligation only when the reconciliation claim carries an independently verified owner receipt for the exact same subject and the current rule set explicitly enables that rule.
3. `ReconciledNotCommitted(subject)` may satisfy the `OwnerNotCommitted(subject)` obligation only with an independently verified exact-subject non-commit receipt and an explicit rule-set entry.

No other implication is inferred by name similarity, signature validity, temporal order, or graph proximity.

Required non-implications:

- `LocalTransportAccepted` **does not entail** `PeerReceived`.
- `PeerReceived` **does not entail** `ApplicationObserved`.
- `ApplicationObserved` **does not entail** human perception, comprehension or consent.
- `JournalPrefixAnchored` **does not entail** `OwnerCommitted`.
- `AttemptIndependentlyAnchored` **does not entail** owner invocation or owner outcome.
- timeout, cancellation, process restart, transport success, checkpoint inclusion, or operator convenience cannot resolve `OwnerOutcomeUnknown`.
- a valid signature cannot override an unauthorized issuer, mismatched subject, stale authority epoch, invalid policy, expiry or conflicting terminal outcome.

A verifier may return only the claims directly asserted plus claims reached by the closed positive-rule registry. It must never invent an intermediate fact to complete a chain.

## 7. Provenance graph validation

A claim bundle is a directed acyclic graph (DAG), not an arbitrary list of signed JSON objects.

Initial defensive limits (provisional, to be measured):
- maximum 256 claim nodes per verification;
- maximum 16 parent references per claim;
- maximum graph depth 32;
- maximum encoded bundle size 256 KiB;
- parent digests are unique and sorted in canonical byte order;
- every referenced parent exists, hashes to the referenced digest, and has the same canonical subject unless an explicitly registered cross-subject proof rule permits otherwise;
- cycles, duplicate claim digests with different bytes, unknown claim types, unknown critical schema versions, or malformed canonical encodings fail closed.

The graph is verified from trusted root issuer keys and the configured rule set. A claim's parent reference is not itself proof that the parent is true; each parent is independently verified before it can support a rule.

Conflicting `OwnerCommitted` and `OwnerNotCommitted` claims for the same operation + Attempted event are not resolved by “last write wins”. The result is `Conflicting` and blocks further mutation/release until an independently authorized reconciliation resolves it. Conflicts must be surfaced, not dropped during deduplication.

## 8. Verification result is not a dispatch capability

The verifier constructs an opaque `VerifiedEvidenceSetV1` only after:
1. canonical decode and size/depth/node-limit checks;
2. exact subject equality;
3. issuer/key/delegation-role verification;
4. cryptographic signature verification over the exact payload bytes;
5. freshness and revocation checks;
6. parent existence, digest and DAG validation;
7. registered entailment evaluation;
8. terminal-outcome conflict detection;
9. verifier-rule-set version compatibility.

The relying policy engine then returns an explicit assessment:

```text
EvidenceAssessment {
  satisfied_obligations: Set<ClaimType>,
  missing_obligations: Set<ClaimType>,
  unknown_obligations: Set<ClaimType>,
  conflicting_obligations: Set<ClaimType>,
  rule_set_version: VerifierRuleSetId
}
```

Missing, stale, unverifiable or conflicting evidence is never a successful result. `VerifiedEvidenceSetV1` is not an authorization decision, dispatch permit, or effect-owner capability. The policy engine and owner-specific gates retain those responsibilities.

## 9. Assurance-tier obligations

The claim schema carries the policy-assigned typed tier from the WAL-v2 research contract; the envelope cannot choose or downgrade the tier.

- **A0 — ephemeral stream:** LocalTransportAccepted may satisfy the local-send obligation. Receiver decode/playback is a separately measured observer claim. Per-frame signature chains or witness CAS are not required by default.
- **A1 — reversible interaction:** requires the named local owner claim. Target-application consumption is not inferred.
- **A2 — state-changing effect:** requires durable admission/Attempted and exact owner committed/not-committed/unknown evidence, with idempotency or reconciliation policy. Unknown is not terminal success.
- **A3 — irreversible/high-impact:** requires AttemptIndependentlyAnchored before the owner invocation, followed by exact authenticated owner outcome evidence and reconciliation where required.

A0/A1 workloads must not inherit A3 witness round-trips merely because the same claim syntax is shared. TQOT is reported separately by tier and operation class.

## 10. Required negative controls

The benchmark manifest preregisters hostile controls for:
- LocalTransportAccepted promoted to PeerReceived;
- PeerReceived promoted to ApplicationObserved;
- JournalPrefixAnchored promoted to OwnerCommitted;
- AttemptIndependentlyAnchored used without exact Attempted event inclusion;
- sibling OperationId or changed context/resource/lane/direction/tier/policy/authority epoch;
- wrong issuer role, unknown key, revoked key, wrong key epoch or delegation scope;
- stale clock domain, expired wall-clock claim, reused challenge nonce;
- missing parent, mismatched parent digest, duplicate parent, cycle, over-depth or oversized graph;
- a parent graph with a different subject or verifier rule-set version;
- conflicting OwnerCommitted and OwnerNotCommitted;
- timeout/restart/transport success used to resolve OwnerOutcomeUnknown;
- legacy v1 record silently treated as A0/A1 or upgraded to A3 without migration proof.

Target: zero false terminal success and 100% rejection of registered hostile mutations. These are correctness targets, not measured results.

## 11. Industry comparison and opportunity

| System / standard | What it contributes | What Xenia must add |
|---|---|---|
| RATS / RFC 9334 | Role separation among Attester, Verifier and Relying Party; evidence appraisal and freshness concepts | Operation-specific issuer ceilings and outcome-specific non-implications |
| in-toto Statement | Subject digest binding and typed predicate identity | Canonical OperationId, policy/tier/authority scope and lifecycle semantics |
| DSSE | Signature envelope and pre-authentication encoding | Issuer trust, revocation, operation scope and claim truth ceiling |
| Certificate Transparency / RFC 9162 | Merkle inclusion and append-only consistency proofs | Exact effect semantics and separately authenticated witness-root trust |
| Kafka / Temporal (separate lifecycle work) | Scoped delivery/idempotency/retry contracts | A cross-component evidence claim model that makes UNKNOWN and observation boundaries explicit |

The opportunity is not to replace these standards. It is to compose their strongest pieces into a narrower, operation-centric evidence calculus.

## 12. Benchmark and qualification plan

See `benchmarks/evidence-claim-entailment-v0.1.json`.

Correctness:
- false accepted claims: 0;
- false terminal success: 0;
- issuer-role violations accepted: 0;
- subject substitution accepted: 0;
- invalid parent/cycle accepted: 0;
- conflicting owner outcomes treated as success: 0;
- registered hostile mutation kill rate: 100%.

Performance:
- verification p50/p95/p99/p999;
- claim nodes and parent references verified per second;
- graph depth/fanout versus latency;
- signature verification cost by issuer-key cache state;
- canonical decode and DAG-validation cost;
- allocations, bytes and CPU per verified terminal outcome;
- offline verification reproducibility;
- TQOT and UNKNOWN fraction/age by assurance tier.

Fixture sizes: 1, 2, 8, 32, 128 and 256 claims; graph depths 1, 4, 8, 16 and 32; parent fan-out 0, 1, 4, 8 and 16. Measure both valid graphs and hostile graphs failing at the first/last validation step. Use pinned hardware/compiler/cryptographic provider, raw samples, confidence intervals and exact commit hashes.

Do not compare a signature-only microbenchmark to end-to-end verification. Do not compare model-only claims/s to production TQOT. No SOTA claim is allowed until an independent verifier reproduces the same fixtures and results.

## 13. Explicit exclusions

This research does not prove arbitrary claims about the external world, make an untrusted issuer truthful, turn Merkle inclusion into owner truth, turn a verified claim set into authorization, provide an A3 witness backend, implement WAL v2, or establish exactly-once effects. Those boundaries remain owned by #545, #552, #562 and #563.

## 14. Normative references

- RFC 9334, *Remote ATtestation procedureS (RATS) Architecture*: https://www.rfc-editor.org/rfc/rfc9334.html
- in-toto Attestation Statement v1: https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
- in-toto Predicate layer: https://github.com/in-toto/attestation/blob/main/spec/v1/predicate.md
- DSSE Envelope v1.0.2: https://github.com/secure-systems-lab/dsse/blob/master/envelope.md
- RFC 9162, *Certificate Transparency Version 2.0*: https://www.rfc-editor.org/rfc/rfc9162.html

RATS is an informational architecture, in-toto defines the subject/predicate structure, DSSE defines a signature envelope, and RFC 9162 defines transparency-log proofs. Xenia's issuer ceilings and effect entailment rules remain Xenia-specific policy.
