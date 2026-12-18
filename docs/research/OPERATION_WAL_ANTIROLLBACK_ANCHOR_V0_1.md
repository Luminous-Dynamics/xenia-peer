# Witness-backed operation-WAL anti-rollback anchors v0.1

## Status

This work adds two parts:

1. A format-agnostic, local WAL prefix verifier in the permissive xenia-peer-core crate.
2. An AGPL companion crate, xenia-operation-wal-anchor, that reuses xenia-ledger's signed checkpoints and independent-witness quorum format.

The benchmark matrix is preregistered and unmeasured. The implementation does not yet include a network witness service, an external compare-and-swap store, TPM/NV-counter integration, or durable multi-witness consensus.

## Threat and security contract

A hash-chained local WAL detects malformed records and accidental or unsophisticated in-place edits. It does not by itself detect a snapshot restore to an earlier, internally valid prefix: the old file already contains a valid old head and all the old links.

The anchor commits to all these fields:

- Authenticated session fingerprint.
- Monotonic clock domain.
- WAL record sequence.
- BLAKE3 hash-chain head.
- Highest admitted operation sequence.

The companion crate hashes that canonical head using the domain tag XENIA-OPERATION-WAL-ANCHOR-V1, signs the commitment in an existing LedgerCheckpoint, and reuses CheckpointWitnessBundle for independent countersignatures.

The verifier requires:

1. The expected ledger signing key.
2. The expected session fingerprint and clock domain.
3. Exact agreement between checkpoint height, checkpoint head commitment and the supplied WAL head.
4. A nonzero quorum of distinct trusted witness keys.
5. Checkpoint freshness/future-skew policy for the current anchor.
6. Non-regressing checkpoint height/time and operation-sequence high-water when advancing.

On startup, verify_startup checks freshness, checkpoint integrity and witness quorum, then calls the core's verify_anchored_prefix. That core method scans the entire on-disk WAL and checks canonical framing, schema, session, clock domain, record sequence, previous-hash links, record hashes, event-tick monotonicity, operation-sequence monotonicity, the exact digest and operation-sequence high-water at the retained anchor height, and that the file's terminal head still matches the open writer.

A valid local WAL that is older than the retained anchor is rejected, even if the older file is internally consistent.

## Why the adapter is a separate crate

The repository deliberately keeps xenia-peer-core under Apache-2.0 OR MIT so third-party clients can reuse session and transport primitives. xenia-ledger is AGPL-3.0-or-later. The checkpoint/witness adapter therefore lives in the AGPL-licensed xenia-operation-wal-anchor companion crate; the permissive core does not acquire the ledger dependency or change license.

## Advancement protocol

The intended deployment workflow is:

1. The WAL writer calls head_candidate() after a durable WAL append/sync.
2. The anchor service verifies the candidate's ledger signature, session/clock identity and monotonic sequence against its last independently retained checkpoint.
3. The service verifies that the candidate is current for the operation source. Where the service accepts a WAL suffix, it should verify the complete framed suffix from the previously retained WAL head, not merely trust a caller-supplied larger sequence.
4. The service signs/countersigns the candidate and atomically persists the new anchor using compare-and-swap against the exact previous checkpoint fingerprint or a protected monotonic counter.
5. The client receives and stores the signed witness bundle outside the WAL's failure domain.
6. On restart, the latest independently retained bundle is verified before protected mutations resume; the local WAL must contain its exact witnessed prefix.

The method verify_successor_against_journal checks the local side of this transition: the old witnessed prefix must be present, the candidate must be a monotonic successor, and the candidate must exactly equal the current local WAL head. It deliberately does not perform the external write. The caller still needs an independent store that atomically compares the expected previous fingerprint/sequence and durably retains the successor.

Do not store the only anchor beside the WAL, inside the same snapshot, or on the same rollback-prone volume. A local backup of both files does not create an independent trust domain.

## Evidence truth versus evidence continuity

A witness-backed checkpoint proves that a particular head commitment was signed and independently observed. It does not prove that every event represented by the WAL is factually true, authorized, or correctly interpreted. The WAL's evidence digests remain commitments supplied by the effect-owning subsystem.

For a production witness service, each stage that asserts an external effect must be bound to an authenticated effect-owner receipt. The witness service should validate signed receipt provenance or a separately attested evidence policy before it records an assurance claim. A valid chain of unverified claims is still a chain of unverified claims.

The current prototype is intentionally honest about this boundary:

- It protects a retained prefix from silent rollback.
- It binds the head to session, clock, WAL height, record-chain digest and operation-sequence high-water.
- It verifies the witness quorum and the local file's exact prefix.
- It does not turn unkeyed WAL events into signed facts.
- It does not protect the unanchored suffix from a fully compromised host that can rewrite and re-anchor it using the checkpoint signing authority.
- It does not prevent a malicious witness quorum from signing an inconsistent history.

## Industry comparison and research opportunity

| System | Core mechanism | What Xenia can reuse | Remaining gap / differentiation |
|---|---|---|---|
| The Update Framework (TUF) | Persisted metadata versions and expiry to reject rollback/freeze | Monotonic sequence and freshness semantics | Xenia binds operation-effect evidence and session identity, not just repository metadata |
| Certificate Transparency (RFC 9162) | Signed tree heads plus Merkle inclusion/consistency proofs | Independent checkpoints and witnessed continuity | Xenia currently uses a hash-chain WAL and scans it linearly; no Merkle consistency proof yet |
| Sigstore Rekor | Append-only transparency log, signed checkpoints, inclusion proofs and independent monitors | Quorum/witness retention and offline-verifiable commitments | Xenia must still implement an external CAS/witness service and prove each appended suffix |
| Google Trillian | Verifiable append-only Merkle logs and consistency proofs | A possible future proof backend | Xenia's current local prefix scan is O(N), not O(log N) |
| PostgreSQL WAL | Write-ahead logging and durable local crash recovery | Durability and recovery discipline | A local WAL alone is not an independent rollback anchor |

The paradigm shift is from "hash the log" to "maintain a witnessed monotonic history." A local append-only file is not enough when the attacker can roll back the file, its metadata and its local checkpoint together.

A second shift is to make continuity proofs logarithmic. The current exact-prefix scan is a conservative reference verifier with O(N) read cost. For larger histories, evaluate a Merkle Mountain Range or transparency-log segment model with O(log N) consistency proofs, while preserving the operation-stage state machine and the exact sequence/high-water binding.

Primary references:

- TUF specification, rollback and freeze handling: https://theupdateframework.github.io/specification/latest/
- Certificate Transparency v2, RFC 9162: https://www.rfc-editor.org/rfc/rfc9162
- Sigstore Rekor overview: https://docs.sigstore.dev/logging/overview/
- Sigstore security model and independent monitoring: https://docs.sigstore.dev/about/security/
- Rekor consistency-proof and witness design: https://github.com/sigstore/architecture-docs/blob/main/rekor-spec.md
- Trillian verifiable log: https://github.com/google/trillian

## Benchmarks and qualification

See benchmarks/operation-wal-antirollback-anchor-v0.1.json. All performance values are provisional targets, not measurements.

Correctness gates are absolute:

- Zero acceptance of a WAL missing a retained witnessed prefix.
- Zero acceptance of a candidate with a wrong session, clock domain, signing key, head commitment or non-monotonic sequence.
- Zero acceptance below the configured independent witness quorum.
- Zero startup acceptance of an expired/frozen current anchor under a nonzero freshness policy.
- Zero acceptance of a same-height fork or conflicting checkpoint.
- Zero success if the on-disk WAL has changed after the open writer verified its terminal head.

Performance comparisons must separate signature/quorum verification, local prefix scan, external witness round-trip and remote durable compare-and-swap. Never mix network latency into local cryptographic benchmark numbers.

## Next integration gates

1. Implement a remote anchor-store interface with compare-and-swap on exact prior checkpoint fingerprint and monotonic sequence.
2. Define the witness's independent suffix-validation policy and authenticate effect-owner receipts.
3. Test crash recovery around local WAL sync, witness acceptance, witness quorum, external CAS, and client receipt persistence.
4. Explore a Merkle Mountain Range or signed segmented-WAL design to reduce prefix verification from O(N) to O(log N).
5. Run the preregistered matrix and publish raw samples, exact commits, toolchain, hardware, witness topology and fault schedule.
