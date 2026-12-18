# Independently witnessed operation-WAL checkpoints v0.1

## Status

This branch adds a standalone, payload-free checkpoint and witness-verification primitive on top of the durable operation WAL in PR #547. It is not wired into live operation senders, restart admission, a remote witness service, or a deployment's trust-root distribution yet. The benchmark matrix is preregistered and unmeasured.

The implementation is in the permissively licensed xenia-peer-core crate. It deliberately does not depend on the AGPL xenia-ledger crate. The existing xenia-ledger checkpoint/witness work is an architectural precedent, not a dependency.

## Threat model and guarantee

The WAL uses a domain-separated BLAKE3 hash chain. It detects mutation, reordering, broken links, and complete-record corruption within the retained file. A local attacker who can replace the complete file can still restore an older valid prefix or rewrite the entire file and recompute its unkeyed chain.

A local head candidate is therefore not an anchor. A separate checkpoint must be signed by a key pinned independently of the WAL file, and an independent witness must retain that checkpoint outside the WAL host's trust domain.

A checkpoint sequence number alone is insufficient. A compromised host key could sign a larger sequence over a divergent log. The witness must verify that the candidate Merkle root extends the exact previously retained root before countersigning it.

This branch provides:
- an Ed25519 host-signed checkpoint binding session, clock domain, WAL sequence, WAL chain head, Merkle root, last operation-sequence high-water, host public key and timestamp;
- a Merkle inclusion path proving that the final WAL record hash is the final leaf in the signed Merkle root;
- a compact append-only consistency path between previous and candidate Merkle roots;
- a witness bundle that binds the exact previous and candidate checkpoints;
- M-of-N signature verification over a configured set of distinct witness keys;
- an optional freshness policy for checkpoint age and future clock skew.

The cryptographic guarantee is conditional: the host key must be pinned, witness keys must be independently controlled, and each witness must retain its own latest accepted checkpoint. A witness must compare the bundle's previous checkpoint with that retained checkpoint, not accept the bundle's nominated predecessor. The API's verify_quorum method therefore requires the verifier to pass expected_previous explicitly.

## Merkle construction

The leaf input is the exact 32-byte BLAKE3 record hash already stored in each WAL record. Leaves and internal nodes use distinct Xenia-specific BLAKE3 domain separators and the CT-style markers:
- leaf: domain tag + 0x00 + record_hash;
- internal node: domain tag + 0x01 + left_root + right_root;
- empty tree: a separate domain-separated constant.

The tree splits each non-leaf node at the largest power of two strictly smaller than its leaf count. This is the same structural convention used by Certificate Transparency consistency proofs. Xenia's hash function and serialization are different; this is not an RFC 9162 wire-compatible log.

The signed checkpoint also carries an inclusion path for the WAL's final record hash. This is important: signing a WAL hash-chain head and a separate Merkle root without proving that the WAL head is actually included in that Merkle tree would leave two independently signed claims with no cryptographic relation.

Consistency proofs establish that all leaves in the earlier tree remain the exact prefix of the newer tree. They are bounded by the tree depth, rather than requiring a witness to download every intermediate WAL record. For the current 32 MiB / 1 KiB-record bound, the record-hash vector is at most about 1 MiB and proof paths fit within the explicit 64-node cap.

## Witness roles and workflow

1. **WAL host:** syncs each WAL transition, derives the candidate checkpoint using a dedicated checkpoint-signing key, and serves the checkpoint plus a consistency proof from the last retained checkpoint.
2. **Independent witness:** pins the host key; loads its own latest checkpoint from independent durable storage; checks session, clock domain, host key, monotonic time, WAL sequence, operation sequence and the consistency proof; only then signs the exact candidate/previous-checkpoint fingerprint.
3. **Checkpoint aggregator/distributor:** collects signatures from independent witnesses, checks unique configured keys and the M-of-N threshold, compares checkpoint views from multiple witnesses, and distributes the witnessed checkpoint to clients.
4. **Restoring client:** loads its independently retained checkpoint or witness bundle, checks the latest bundle against the exact retained previous checkpoint, checks freshness, then verifies that the local WAL prefix matches or extends the witnessed Merkle head before admitting any new protected mutation.

The initial checkpoint is a trust-on-first-use event. It must be explicitly pinned by the deployment or operator. It does not retroactively prove the earlier history before that baseline.

The host and witness keys must not be the same. The API rejects a witness signature made by the host checkpoint key. In a real deployment, keys must also be assigned to separate administrative and infrastructure trust domains. Three witness keys on one VM under one administrator do not create meaningful independence.

## What consistency proves — and what it does not

A Merkle consistency proof establishes that the exact leaves committed by the earlier checkpoint remain a prefix of the candidate tree. It does not reveal the new suffix records, validate their Bincode encoding, replay their operation-state transitions, or prove that the new records represent authorized effects. The witness can attest append-only continuity while making no claim about the semantic validity of the new suffix.

This separation matters under host-key compromise. A compromised host key can sign a candidate tree whose prefix is consistent but whose newly appended leaves do not represent a valid Xenia operation WAL. The proof still prevents rewriting the previously witnessed prefix; it does not make the new records truthful.

There are two distinct witness profiles:

- **Continuity witness (implemented here):** verifies the pinned host signature, session/clock identity, monotonic checkpoint fields, final-leaf inclusion and exact Merkle consistency from its own retained checkpoint. It signs only that the new commitment extends the prior commitment.
- **Semantic WAL witness (not implemented):** receives a privacy-reviewed suffix containing the necessary record bodies, validates each frame and record hash, replays the stage/state machine, verifies sequence and previous-hash links, checks operation-sequence and lifecycle invariants, and only then countersigns. A deployment must assess whether disclosing operation identifiers, permission lanes, logical ticks and resource/context digests to independent witnesses is acceptable. Raw payloads remain prohibited.

A deployed witness also needs a durable, atomic state transition. Before countersigning it must compare the candidate's previous checkpoint with its own stored head, prevent two competing children of the same retained head from both being accepted, and sync the new head before acknowledging acceptance. This PR provides stateless proof and bundle verification primitives; it does not implement that persistent service/state store. M-of-N signatures without retained witness state and checkpoint gossip do not, by themselves, eliminate split views.

## Industry comparison

| System | Established technique | Xenia adaptation |
|---|---|---|
| Certificate Transparency v2 (RFC 9162) | Signed tree heads, Merkle inclusion proofs, Merkle consistency proofs, external monitors | Use CT-style append-only consistency for WAL record hashes, with BLAKE3-specific domains and an operation-WAL schema |
| TUF | Persisted trusted metadata versions, root rotation and timestamp expiry to detect rollback/freeze | Persist witness high-water state separately, require monotonic WAL sequence and configurable checkpoint freshness |
| Sigstore Rekor | Append-only transparency log, independently operated witnesses, consistency monitoring and checkpoint distribution | Make the witness explicitly retain its own prior operation-WAL checkpoint and require append-only proof before countersigning |
| PostgreSQL WAL | Write-ahead durability and recovery under configured sync policy | Keep local write-ahead effect ordering; add an external rollback boundary beyond local fsync |
| Kafka / broker acknowledgements | Guarantees constrained by producer, broker, consumer and external side-effect boundaries | Continue to distinguish WAL durability, local transport acceptance, peer receipt and effect observation; no universal exactly-once claim |

The new contribution is not a new Merkle-tree primitive. It is integrating operation-aware context and effect-stage evidence, durable WAL recovery, separately pinned host identity, independent witness state and a fail-closed restore gate into one lifecycle. The meaningful comparison target is whether a protected remote operation can be proven not to disappear or fork across a crash, restore or compromised-host rollback—not whether the raw Merkle algorithm is faster than CT.

References:
- RFC 9162, Certificate Transparency Version 2.0, especially sections 2.1.3-2.1.4 and 8.3: https://www.rfc-editor.org/rfc/rfc9162.html
- The Update Framework current specification, especially persisted root metadata version and timestamp expiry: https://theupdateframework.github.io/specification/latest/
- Sigstore Rekor specification, including logically separate witnesses and split-view detection: https://github.com/sigstore/architecture-docs/blob/main/rekor-spec.md
- Sigstore Rekor overview and auditing: https://docs.sigstore.dev/logging/overview/
- Sigstore Rekor v2 witness work and current design notes: https://github.com/sigstore/rekor-tiles/issues/77

## Implementation boundaries

Implemented in this branch:
- an ordered in-memory vector of exact WAL record hashes; replay rebuilds it and append adds a hash only after sync_data succeeds;
- Merkle root, final-leaf inclusion path, consistency-path generation and verification;
- signed operation-WAL checkpoints;
- monotonic checkpoint verification with session/clock/key/sequence/time constraints;
- independent witness bundles and bounded M-of-N verification;
- host/witness key separation;
- optional checkpoint age/future-skew verification;
- tests for all small consistency prefixes, all small inclusion positions, a 32,768-record maximum-WAL proof-bound case, altered/truncated/extra proofs, forked history, replay-stable checkpoint generation, quorum behavior and trust-on-first-use bootstrap.

Not implemented yet:
- a networked independent witness service and its durable storage backend;
- witness-key provisioning, rotation, revocation and recovery;
- gossip/distributor protocol for comparing signed checkpoint views between witnesses;
- persistence of the latest witness bundle in the M1 runtime's startup/restart path;
- mandatory restore gating before the live dispatch gate accepts operations;
- checkpoint scheduling, batching and remote witness timeout policy;
- checkpoint/witness signature agility or post-quantum signature profile;
- a platform-qualified power-loss and filesystem fault campaign.

Do not claim that a local witness cache, a host-served witness response, or a self-signed checkpoint provides rollback protection. A witness service that cannot prove independent durable retention is only another copy in the same trust domain.

## Performance and correctness targets

See benchmarks/operation-wal-witness-v0.1.json. It is preregistered and unmeasured.

Target metrics:
- Merkle consistency path size no greater than 64 nodes at the current maximum WAL size;
- proof verification rejects every altered, shortened, extended, wrong-prefix, wrong-root and forked proof in the test corpus;
- checkpoint generation p99 <= 25 ms at the 32,768-record bound on a published x86_64 reference runner;
- consistency-proof generation p99 <= 25 ms at the maximum bound;
- consistency-proof verification p99 <= 1 ms for a 64-node upper bound;
- 3-witness Ed25519 quorum verification p99 <= 5 ms on the reference runner;
- ordered record-hash retention <= 1 MiB at the configured maximum;
- zero acceptance of rollback, same-height forks, wrong host keys, missing prior checkpoints, stale checkpoint beyond policy, duplicate/untrusted witness keys or insufficient quorum.

These are targets, not measured results. The current implementation recomputes Merkle roots and proof nodes from the retained record-hash vector when checkpointing. A future optimized version can retain a Merkle frontier or incremental node cache, but it must be differentially verified against this simple reference implementation.

## Required next integration steps

1. Add a separately deployed witness service with durable high-water storage and an explicit threat-domain description.
2. Pin host checkpoint key and witness key set/quorum policy in trusted client configuration.
3. Persist the last witnessed bundle outside the WAL directory (separate account/device or remote trust domain).
4. During restore, verify the local WAL's signed checkpoint and Merkle inclusion, then require extension from the retained witnessed checkpoint before admitting mutations.
5. Add witness gossip/distribution or a transparency aggregator so different clients cannot silently receive different valid checkpoint views.
6. Add crash/power-loss tests around WAL fsync, checkpoint publication, witness acceptance and restore admission.
7. Publish raw benchmarks and exact commit/environment receipts. Keep queued/skipped CI jobs and model-only results distinct from live multi-process qualification.
