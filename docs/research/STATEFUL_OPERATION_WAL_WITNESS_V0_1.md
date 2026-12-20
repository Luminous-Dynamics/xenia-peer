# Stateful operation-WAL witness service v0.1

## Status

This branch adds a stateful witness protocol and a storage interface. It does **not** ship a production storage backend. The only concrete backend in this change is an in-memory, test-only implementation. Production safety depends on a separately operated service or HSM-backed store implementing durable atomic compare-and-swap with rollback-resistant state.

The stateless OperationJournalWitnessBundle signing helper remains useful for offline signature assembly and verification. It is not a production witness service: a stateless helper cannot know whether the same key has already signed a competing successor.

## Security contract

A stateful witness does not accept a predecessor chosen by the caller.

For one session, the service loads its independently retained checkpoint and validates either (a) a strict append-only successor using the Merkle consistency proof, or (b) a same-head timestamp renewal whose WAL sequence, chain digest, Merkle root, and operation-sequence high-water are unchanged while the host timestamp strictly advances. Same-head renewal advances the witness generation without inventing a WAL event. It constructs a receipt that binds:

- session fingerprint;
- witness-local monotonically increasing generation;
- exact previously retained checkpoint fingerprint;
- exact candidate checkpoint fingerprint;
- witness public key;
- timestamp produced by the witness process clock.

The service signs the receipt internally and then submits the new checkpoint plus receipt to the durable store using an atomic compare-and-swap against both the previously observed generation and predecessor fingerprint. It returns the signature only after the store confirms that the exact requested state is durable.

Two important retry cases are distinguished:

1. If the store committed the candidate but the response was lost, a retry of the same candidate returns the original durable receipt.
2. If a different successor won the predecessor CAS, the competing candidate is rejected and no receipt for it is returned.

The store must authenticate writers and provide durable rollback-resistant atomic CAS. A colocated file, local unkeyed database, or process-local mutex is not an independent trust anchor. If an attacker can roll back the witness store itself, the witness can be made to forget the transition and the guarantee is lost.

The storage trait now makes the missing condition explicit: a production implementation must compare its restorable database row with a monotonic generation/fingerprint held outside that database snapshot. If a backup restore or failover presents an older or conflicting row, the store returns RollbackDetected and never signs from that state. The new test-only RollbackResistantMemoryWitnessStore models this separation: restoring an old database snapshot while leaving the protected floor at the newer generation makes both retained-state reads and competing-successor requests fail closed. This is a model of the contract, not a production HSM/TPM implementation or proof that an operator's real storage has this property.

The witness time is generated locally by the witness process. A WAL host cannot choose an arbitrary future witness timestamp to poison future updates. Production deployments still need a time policy: clock regression fails closed, and verifiers must enforce checkpoint and receipt freshness.

## Quorum intersection

For a known committee of n witness identities with at most f Byzantine identities, this version enforces:

- n >= 3f + 1;
- 2q - n > f, where q is the acceptance quorum.

The second inequality guarantees that any two accepted quorums overlap in at least one honest witness. An honest witness signs at most one successor of a given retained predecessor because its durable CAS advances the predecessor state exactly once.

For example, a 4-member committee tolerating one Byzantine witness requires a 3-of-4 quorum. Two 3-of-4 quorums intersect in at least two members; at most one can be Byzantine, so at least one honest witness must be in the intersection and refuse to sign two different successors.

This guarantee depends on operational independence: distinct keys must belong to genuinely separate administrators/failure domains, and their storage must actually implement the durable CAS contract. Four keys held by one process or one administrator are not four independent witnesses.

## v0.1 quorum-frontier limitation

The current verifier requires every receipt in one quorum to name the same predecessor checkpoint fingerprint. This is a deliberately narrow common-frontier rule: it makes quorum verification straightforward, but a healthy witness that is merely behind the selected frontier cannot vote until it first catches up. This is an availability limitation, not a reason to accept a caller-chosen predecessor.

A future protocol version should support per-witness predecessor attestations. Each receipt should carry the witness's exact retained predecessor checkpoint (or a separately addressable, content-addressed checkpoint reference) and a consistency proof from that predecessor to the candidate. The verifier must check for every receipt that:

1. the predecessor is host-signed by the pinned host key and has the same session and clock domain;
2. the candidate is a strict append-only extension of that exact predecessor;
3. the predecessor is no newer than the candidate, and all signed sequence/high-water fields are monotonic;
4. the witness receipt signs the exact predecessor fingerprint, candidate fingerprint, generation and witness identity;
5. no duplicate witness identity is counted twice.

The quorum intersection rule remains unchanged: any two accepted quorums must intersect in more than f identities, and each honest witness's durable CAS refuses a second successor of its own retained predecessor. A verifier must not normalize different predecessor checkpoints to a common caller-supplied digest or silently discard the per-witness proof. This is a v0.2 protocol extension; the v0.1 common-frontier verifier remains the only implemented path here.

## A3 composition boundary

A quorum witness checkpoint is not itself permission to execute an effect. A quorum-anchored A3 capability must bind the exact durable Attempted record: canonical operation ID, operation sequence, session, authority epoch, permission lane, context digest, event sequence/hash, Attempted evidence digest, WAL head sequence and digest, and the exact quorum checkpoint fingerprint plus the verified witness identities and policy.

The issuance verifier must prove that the WAL head checkpoint commits the exact Attempted record, not merely that a quorum signed some checkpoint from the same session. The live A3 owner must still compare the capability's authority epoch with current revocation/consent state inside the owner's actual commit linearization point. A witness quorum protects checkpoint history; it is not a revocation lock and it does not prove the external effect's truth.

The right next integration is a new, explicitly typed QuorumAnchoredAttempt capability and verifier. Do not adapt the single-witness JournalHeadWitness trait by returning one member of a quorum; that would silently downgrade the security contract. Until the new adapter exists, the single-witness A3 capability and quorum checkpoint service remain separate trust paths.

## Relationship to other systems

- TUF uses versioned metadata, expiry, and persisted trusted versions to resist rollback and freeze attacks. Xenia applies a similar freshness/monotonicity discipline to operation-execution history rather than software-update metadata.
- Certificate Transparency (RFC 9162) uses Merkle inclusion and consistency proofs. Those proofs show that one tree is an append-only extension of another; gossip/monitoring is still needed to expose split views. Xenia's per-witness CAS adds stateful refusal to sign a second successor, while quorum intersection makes that refusal survive up to the configured Byzantine bound.
- Kafka's exactly-once guarantees are scoped to transaction and processing boundaries. Xenia must retain stage-specific distinctions: Attempted, owner-committed, transport-accepted, peer-observed, and application-observed are different claims. A witness proves that a checkpoint containing an evidence record is in an accepted history; it does not prove the external effect is true.

References:
- TUF specification: https://theupdateframework.github.io/specification/latest/
- Certificate Transparency v2, RFC 9162: https://www.rfc-editor.org/rfc/rfc9162
- Kafka delivery and transaction semantics: https://kafka.apache.org/design/

## Threat model and non-goals

In scope:
- replacement with an older valid WAL prefix after a checkpoint has been independently retained;
- competing successor attempts presented to the same honest witness;
- replay of a previously accepted exact candidate;
- duplicate witness identities in a quorum;
- untrusted witness keys, host/witness key reuse, malformed signatures, wrong predecessor, and non-monotonic generations;
- stale/future checkpoint and witness receipts when freshness policy is enabled.

Not proved by this module:
- truth of a host's EffectAttempted or owner receipt;
- correctness of a live A3 effect-owner adapter;
- that a witness storage implementation is actually durable or independently administered;
- availability under network partitions or witness outage;
- protection if more than f witnesses are Byzantine or if committee keys share a single compromised trust domain;
- universal prevention of split views outside the quorum/intersection and client-pinning model.

A witness vote should follow local verification of the host signature, predecessor state, Merkle consistency proof, timestamp policy and writer authorization. The witness must not accept a caller-provided previous checkpoint as its only source of truth.

## Integration sequence

1. The WAL host durably appends and syncs the candidate checkpoint inputs.
2. The host sends the signed checkpoint and consistency proof to each independently administered witness.
3. Each witness loads its own retained state and verifies the strict successor.
4. The witness durably CAS-commits the new checkpoint and receipt.
5. The witness returns the already-durable receipt.
6. The host or verifier collects q distinct receipts and verifies them against separately pinned host and witness keys plus the expected predecessor checkpoint.
7. The verifier applies explicit freshness limits and quorum policy before accepting the checkpoint.
8. The A3 effect-owner path separately validates the current authority/revocation state at the owner's actual commit linearization point. A witness checkpoint is not a revocation lock.

Do not issue the receipt before the CAS succeeds. Do not auto-promote a local suffix merely because its hash chain is internally valid. A valid but unanchored suffix requires independent receipt verification and a new witness transition.

## Benchmark plan

See benchmarks/stateful-operation-wal-witness-v0.1.json. Its status is preregistered_unmeasured.

Measure:
- durable witness CAS latency (p50/p95/p99/p999);
- signature creation and verification separately from durable storage;
- quorum completion latency for q-of-n, including slow/unavailable witnesses;
- CAS conflict rate under same-predecessor competing successors;
- restart recovery of witness generation and exact receipt;
- stale/future checkpoint rejection;
- quorum behavior for one Byzantine double-signer;
- witness availability and quorum availability under partitions.

Do not compare a local in-memory mutex test to a remote HSM or separately administered witness service as if they were equivalent. Report storage class, replication mode, durability acknowledgements, hardware, network RTT, committee size, q, f, and raw samples.

Provisional targets, not results:
- zero honest-witness double-signatures for the same predecessor;
- zero accepted checkpoint rollback under the tested witness-store threat model;
- zero duplicate identities counted toward quorum;
- zero stale/future receipts accepted under configured freshness policy;
- p99 stateful witness commit under 50 ms in a same-region replicated-service profile;
- p99 local receipt verification under 5 ms for q <= 7.

These targets are starting points for measurement, not claims about current implementation performance.
