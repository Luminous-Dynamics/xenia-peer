# Effect Evidence Claims and Entailment Rules v0.1

**Status:** research specification; preregistered and unmeasured  
**Issue:** [#565](https://github.com/Luminous-Dynamics/xenia-peer/issues/565)  
**Scope:** payload-free evidence claims, provenance, issuer authority and non-implication  
**Non-goal:** this document does not authorize effects, modify WAL v1, implement a witness service, or claim production verification.

## 1. Design thesis

Xenia should not treat evidence as a boolean success flag or as a list of status labels. It should treat every outcome as a **scoped claim with a named source of truth, a precise subject, a provenance chain, a freshness contract and a bounded semantic ceiling**.

The verifier's primary job is not to make the evidence look stronger. Its job is to prevent unsupported strengthening.

For each protected operation, the system should be able to answer:

- What exact operation is this claim about?
- Which component observed or committed the fact?
- What evidence did that component produce?
- Which policy and authority epoch were in force?
- What does the evidence establish, and what does it explicitly not establish?
- Is the evidence still fresh and valid under the relying party's policy?
- Which independent sources can reproduce the verification?

This creates an evidence calculus above the lifecycle state machine. It composes existing work without conflating authorization, operation identity, effect ownership, observation or journal transparency.

## 2. Relationship to current Xenia contracts

| Existing work | Responsibility | This specification adds |
|---|---|---|
| #531 operation evidence | Lifecycle stages and their claim ceilings | Typed, independently verifiable claims and provenance |
| #545 live owner integration | Actual source-of-truth boundary for each effect | Issuer authority per claim type and adapter |
| #547 / #554 WAL recovery | Durable history and complete recovery projection | Claims that bind to exact WAL sequence/hash |
| #552 independent witness | Monotonic journal-prefix anchoring | A rule that anchoring is not external effect truth |
| #553 Mycelix checkpoint | Cross-system canonical checkpoint statement | A portable, typed effect-claim statement |
| #556 / #560 operation identity | Permanent OperationId and verified admission capability | Exact subject/context binding across claim composition |
| #557 / #558 fault model | Deterministic schedule and replay oracle | Adversarial claim-graph fixtures and semantic mutation controls |
| #561 / #562 A3 gate | Independent Attempted anchoring before high-impact owner call | A bounded claim for the anchored Attempted event |
| #563 assurance tier | Trusted policy assigns A0-A3 | Claims carry the assigned tier but cannot assign or downgrade it |

The current lifecycle remains authoritative. This document must not rename lifecycle states or silently change WAL v1. If a future claim field requires a persisted schema change, it must be introduced through the explicit schema-v2/migration process in #563.

## 3. Claim envelope

A candidate v1 claim envelope should include the following logical fields. Exact wire encoding and signature algorithms are to be frozen only after cross-repository review.

### Subject binding

- Schema identifier and version.
- Claim type identifier.
- Canonical, unchanged OperationId.
- Exact operation-context digest and authenticated session commitment.
- Policy digest and trusted policy-assigned assurance tier.
- Authority epoch and scope: lane, direction and privacy-preserving resource commitment.
- Relevant WAL event sequence and event hash, owner receipt digest, or parent claim digest.

No receipt for a sibling operation, different context, different authority epoch or different policy decision may satisfy the subject.

### Issuer and source

- Issuer identity and role.
- Key/delegation identity and epoch.
- Effect-owner or observer adapter identity and implementation version.
- Claim-type authorization profile identifying which issuer roles are permitted to assert the claim.
- Source evidence commitment and signature/attestation reference.

Possession of a valid signing key is not sufficient to assert every claim type. The verifier must check that the issuer is entitled to assert this specific fact for this specific scope.

### Time and freshness

- Event sequence and clock-domain identifier.
- Timestamp with explicit semantics: event time, receipt time, observation time or checkpoint time.
- Optional wall-clock expiry.
- Optional verifier challenge/nonce or monotonic authority/checkpoint watermark.
- Freshness policy identifier and version.

Monotonic ticks from different clock domains must never be compared as if they shared an epoch. Wall-clock timestamps do not establish strict event ordering. Freshness is evaluated by the relying policy, with explicit bounded-staleness or nonce-based profiles where suitable.

### Provenance edges

- Parent evidence/claim digests.
- Rule-set identifier and version used for any derived claim.
- Verifier identity and result commitment.
- Conflict/supersession references where later evidence corrects or disputes an earlier statement.

The graph must be acyclic, bounded in depth/fanout/encoded size and deterministic to verify. Parent references alone never create an implication; a versioned rule must authorize the derivation.

## 4. Claim taxonomy and semantic ceilings

The following taxonomy is a minimum starting point. It deliberately distinguishes facts that conventional remote-session systems often collapse into a single sent/complete status.

| Claim | Permitted source | Maximum fact established | Does not establish |
|---|---|---|---|
| AuthorizationAdmitted | Trusted authorization/admission boundary | Exact operation was admitted under the bound policy and epoch | Attempt, dispatch or effect |
| AttemptDurablyRecorded | Verified WAL writer/replayer | Attempted record is present in the verified local WAL | Independent rollback resistance or owner invocation |
| AttemptIndependentlyAnchored | Trusted external journal witness plus WAL verifier | Exact Attempted event is included in the witness-accepted prefix | Owner invocation or effect outcome |
| OwnerCommitted | Actual effect-owning subsystem | Owner's defined local commit point was crossed | Peer receipt, application processing or human perception |
| OwnerNotCommitted | Actual effect owner | Owner proves its local commit point was not crossed | That no other system performed a related action |
| OwnerOutcomeUnknown | Owner/recovery boundary | Outcome cannot presently be determined | Failure, non-commit or retry safety |
| LocalTransportAccepted | Local transport adapter | Local API/transport accepted the request under its contract | Peer receipt or application processing |
| PeerReceived | Authenticated receiving peer boundary | Exact peer received the operation/envelope | Target application consumed or applied it |
| ApplicationObserved | Authenticated application-level observer | Named application boundary observed the exact outcome | Human perception or comprehension |
| JournalPrefixAnchored | Independent witness | A specific journal prefix/head was accepted under witness policy | Truth of any external effect represented by a record |
| ReconciledNotCommitted | Authorized independent reconciler using owner-specific evidence | The original exact operation is proven not committed | That retry is safe unless idempotency and current authority also hold |
| ReconciledCommitted | Authorized independent reconciler using owner-specific evidence | The original exact operation is proven committed | Remote/application observation |
| ReconciledObserved | Authorized independent reconciler using layer-specific observation | The exact stronger observation is proven | Any higher-level human or business outcome not measured |

Human perception is intentionally not inferred from ApplicationObserved. Do not emit a “user saw it” claim unless a separate, appropriate human-observation protocol exists and the privacy/consent boundary permits it.

## 5. Explicit non-implication rules

The verifier must enforce these as negative rules, not merely rely on developers remembering them:

1. LocalTransportAccepted does not entail PeerReceived.
2. PeerReceived does not entail ApplicationObserved.
3. ApplicationObserved does not entail human perception, comprehension or intent.
4. JournalPrefixAnchored does not entail OwnerCommitted.
5. AttemptIndependentlyAnchored proves only that the Attempted record is in the accepted prefix. It does not prove the owner call occurred.
6. A valid signature proves origin/integrity under a key policy, not truth of arbitrary statement content.
7. A Merkle inclusion proof proves inclusion relative to a particular root. It does not, by itself, authenticate the root or establish external effect truth.
8. Timeout, process restart, network error, retry exhaustion or a missing receipt cannot turn Unknown into NotCommitted.
9. A higher assurance tier is not evidence that its obligations were met; the verifier must check the actual required receipts.
10. A newer claim cannot silently rewrite history. Corrections must reference the prior claim and preserve its status as a historical assertion.

Positive entailment must be narrow and explicit. For example, a signed, authenticated owner receipt may support OwnerCommitted only if the receipt is from the registered owner adapter, binds the exact OperationId/context, names the owner commit-point contract and passes freshness and authority checks.

## 6. Verification result is not a capability

The verifier should return an opaque VerifiedEvidenceSet or a similarly constrained positive type. It is constructed only after:

- canonical encoding validation;
- issuer/key/delegation validation;
- issuer-role-to-claim authorization;
- exact OperationId and context equality;
- authority epoch, policy digest and assurance-tier checks;
- freshness and revocation checks;
- parent-reference and derivation-rule verification;
- graph acyclicity, size and depth limits;
- conflicting-claim detection.

The result should preserve explicit per-obligation outcomes such as Satisfied, Unsatisfied, Unknown, Conflict, Expired and Revoked. Missing evidence is never success.

VerifiedEvidenceSet is **not** a dispatch capability. It must not replace VerifiedAdmittedOperation, VerifiedAttemptedOperation or any owner-side one-shot permit. A relying policy may consume verified claims to decide what is allowed, but authorization and effect admission remain separate contracts.

## 7. UNKNOWN and reconciliation

Unknown is an epistemic state, not an error code to be normalized away.

- Unknown remains attached to the original OperationId and context.
- No generic retry policy may dispatch the same effect while its outcome remains unknown.
- Reconciliation must use evidence from the subsystem that owns the relevant commit point.
- A reconciliation statement must bind the exact original OperationId, context, owner identity, attempt generation and receipt/proof.
- Conflicting reconciliation claims must produce Conflict and block mutation.
- ReconciledNotCommitted may permit a new attempt only after current authorization is re-evaluated and the effect owner proves the original operation did not commit, or after an explicit durable idempotency contract establishes safe deduplication.
- Reconciliation must never mint a new operation ID to hide the unresolved original.

## 8. Interoperability with established standards

### IETF RATS — RFC 9334

Reuse the role separation among Attester, Evidence, Verifier, Attestation Result and Relying Party. RATS also makes evidence freshness an explicit architectural decision and describes time-, nonce- and epoch-based approaches. Xenia's protocol must define freshness semantics per claim type rather than using a single timestamp for every domain.

Reference: https://www.rfc-editor.org/rfc/rfc9334.html

### IETF SCITT — RFC 9943 (June 2026)

SCITT supplies a useful signed-statement and transparency-receipt layer using COSE and verifiable data structures. A Transparent Statement can carry a receipt proving that a signed statement was registered in a transparency service.

Critical boundary: RFC 9943 explicitly notes that issuers can make false statements. A receipt proves registration/inclusion, not the accuracy of the issuer's statement. Xenia should reuse SCITT/COSE/RFC 9162 mechanics where interoperability is valuable while keeping owner-specific truth and effect-claim entailment in the Xenia verifier.

Reference: https://www.rfc-editor.org/rfc/rfc9943.html

### Certificate Transparency — RFC 9162

Use Merkle inclusion and consistency proof mechanics for journal/checkpoint transparency where appropriate. A proof is evaluated relative to a specified tree head; authenticating that head and trusting the witness remain separate requirements.

Reference: https://www.rfc-editor.org/rfc/rfc9162.html

### in-toto Attestation

Its Statement structure binds a typed predicate to subject digests. Xenia can reuse the subject/predicate separation concept, while defining effect-owner semantics and issuer ceilings that are specific to remote effects.

Reference: https://github.com/in-toto/attestation

## 9. Adversarial fixture matrix

The companion manifest preregisters fixtures and mutations. At minimum, it must reject:

- local transport acceptance promoted to peer receipt;
- peer receipt promoted to application observation;
- application observation promoted to human perception;
- witness inclusion promoted to owner truth;
- Attempted checkpoint proof presented as proof that the owner ran;
- an owner receipt bound to a different OperationId or context;
- changed lane, direction, resource, consent, policy, tier or authority epoch;
- revoked, expired, wrong-role or wrong-generation issuer keys;
- stale/forked witness checkpoints or an unanchored WAL suffix;
- UNKNOWN resolved by timeout or unsigned operator assertion;
- cyclic, oversized, over-depth or ambiguous provenance graphs;
- conflicting committed and not-committed claims;
- policy/rule-set downgrade or unapproved cross-version derivation;
- duplicate receipts being counted as separate independent witnesses.

Target 100% rejection of the registered critical mutants. Do not use a generic mutation score as a substitute for this explicit list.

## 10. Benchmark programme

Correctness is a hard gate; performance is measured only after correctness.

For each valid and invalid fixture set, capture:

- claim parse/canonicalization latency;
- signature/key/delegation verification latency;
- witness/Merkle proof verification latency;
- provenance graph closure and conflict-check latency;
- policy-decision latency;
- p50/p95/p99/p999 and raw samples;
- throughput, CPU and bytes per verified claim and per evidence-complete operation;
- graph depth/fanout and parent-reference count;
- cold versus warm key cache;
- offline verification;
- issuer revocation, stale authority and stale witness paths;
- TQOT and UNKNOWN count/age by A0/A1/A2/A3.

Use workloads at 1, 8, 32 and 128 claims per operation and bounded graph depths such as 1, 4 and 8. These are test dimensions, not claimed operating limits. Freeze exact fixture sets and runner identity before comparing results.

Zero false claim promotion and zero false terminalization are the correctness targets. There is no universal latency target until a pinned baseline, real signer/verifier and independent witness implementation exist. Do not compare model verification throughput with remote-session production throughput.

## 11. Implementation sequence

1. Freeze the claim type registry and issuer-role matrix with #545 effect owners.
2. Define canonical subject binding and versioned encoding compatible with #563's WAL schema-v2 migration.
3. Implement the pure Rust verifier and closed rule registry without dispatch side effects.
4. Add positive and negative fixtures, including the SCITT “validly registered but false issuer statement” boundary.
5. Add deterministic graph fuzzing and mutation tests to the #557/#558 fault campaign.
6. Add signed owner receipt adapters only after the real per-lane effect owners are identified and integrated.
7. Add Mycelix interoperability using #553's canonical checkpoint subject and independently verify the cross-repository golden fixtures.
8. Benchmark only after exact-head executable qualification and keep model, native, witness-service and physical observations separately labelled.

## 12. Claim boundary

This specification proposes a machine-checkable way to validate the source, scope, provenance, freshness and semantic limits of Xenia evidence claims. It cannot prove arbitrary external reality. The quality of a claim remains bounded by the trustworthiness and completeness of its named source-of-truth component, verifier policy, key custody, independent witness and observer.

## 13. First executable semantic oracle

The research branch now contains a test-only Rust integration test at:

- `crates/xenia-peer-core/tests/effect_evidence_claim_model.rs`

The reference oracle currently has 30 tests covering:

- exact OperationId, context digest, policy digest, authority epoch, assurance tier, lane, direction and resource binding;
- issuer-role authorization for each claim class;
- explicit non-implications between local transport, peer receipt, application observation, human perception, witness inclusion and owner commit;
- UNKNOWN remaining distinct from NotCommitted and reconciled outcomes;
- signature-invalid, revoked-key, future-issued, expired and stale fixtures;
- conflicting owner outcomes for the same attempt generation;
- duplicate claim identifiers and duplicate parent edges;
- missing provenance parents, cycles, graph-depth limits, per-claim parent fanout and total parent-edge budgets;
- exact verifier-rule-set version and evidence-set size limits.

**Important limitation:** the `signature_valid` field is a hostile-fixture seam. This oracle does not perform cryptographic signature verification, canonical serialization, key discovery, delegation validation, real witness verification, or external owner reconciliation. The 64-bit claim identifiers are local test identifiers, not cryptographic digests. Provenance traversal is bounded by maximum claims, maximum depth, maximum parents per claim and total parent-edge budget. The `VerifiedEvidenceSet` is a private test-model result, not a production capability and must never be wired to dispatch.

The model tests have been written and read back from GitHub. They have **not been compiled or run in this environment**. The draft PR's exact-head CI must validate Rust syntax, formatting and behavior before this work is treated as an executable pass.
