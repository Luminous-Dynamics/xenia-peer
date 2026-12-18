// Copyright (c) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Independent, witness-backed anti-rollback anchors for the operation WAL.
//!
//! A local WAL hash chain detects malformed or modified records, but an
//! attacker who can restore an older, internally valid file can also restore
//! its valid old hash-chain head. This module binds the WAL head to the
//! existing Xenia signed-checkpoint and independent-witness formats.
//!
//! A deployment must retain the latest OperationWalAnchor outside the WAL's
//! storage/failure domain. On recovery, verify the checkpoint and witness
//! quorum, then call OperationWalAnchor::verify_local_prefix before permitting
//! new effects. To advance an anchor, require a monotonic successor, verify
//! that the old witnessed prefix is present in the local WAL, verify that the
//! new candidate exactly matches the current WAL head, and durably compare and
//! swap the new anchor in the independent witness/retention service.
//!
//! These pure Rust types do not themselves provide remote storage, TPM
//! monotonic counters, or crash-safe multi-witness coordination. A local file
//! containing both the WAL and its anchor is not an independent rollback
//! defense.

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use xenia_ledger::{
    CheckpointContinuityError, CheckpointFreshnessPolicy, CheckpointWitnessBundle,
    CheckpointWitnessError, LedgerCheckpoint, Verifier, checkpoint_message,
};

use xenia_peer_core::operation_evidence_wal::{
    DurableOperationJournalHead, DurableOperationEvidenceJournal,
    DurableOperationJournalError,
};

/// Stable schema for an independently witnessed operation-WAL anchor.
pub const OPERATION_WAL_ANCHOR_SCHEMA: &str = "xenia-operation-wal-anchor-v1";

/// Policy required to authenticate a WAL anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationWalAnchorPolicy {
    /// Expected authenticated session identity for this WAL.
    pub session_fingerprint: [u8; 32],
    /// Expected monotonic clock domain for this WAL.
    pub clock_domain: u64,
    /// Expected Ed25519 key that signs the ledger checkpoint.
    pub ledger_public_key: [u8; 32],
    /// Independent witness keys accepted for this WAL/session trust domain.
    pub trusted_witness_keys: Vec<[u8; 32]>,
    /// Minimum number of distinct trusted witness signatures required.
    pub minimum_witness_quorum: usize,
    /// Freshness constraints applied to the candidate checkpoint.
    pub freshness: CheckpointFreshnessPolicy,
}

/// A payload-free WAL head committed by a signed checkpoint and witness quorum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationWalAnchor {
    /// Must equal OPERATION_WAL_ANCHOR_SCHEMA.
    pub schema: String,
    /// Exact local WAL identity and chain head covered by the checkpoint.
    pub head: DurableOperationJournalHead,
    /// Existing Xenia checkpoint and independent countersignatures.
    pub witness_bundle: CheckpointWitnessBundle,
}

impl OperationWalAnchor {
    /// Create a signed anchor candidate from a durable WAL head.
    ///
    /// The returned bundle has no independent witness signatures yet and must
    /// not be trusted as an external rollback anchor until the required witness
    /// quorum signs it and a separate service durably retains it.
    pub fn new(
        head: DurableOperationJournalHead,
        checkpoint_signing_key: &SigningKey,
        timestamp_unix_secs: u64,
    ) -> Result<Self, OperationWalAnchorError> {
        let ledger_public_key = checkpoint_signing_key.verifying_key().to_bytes();
        let head_hash = operation_wal_head_commitment(&head);
        let message = checkpoint_message(
            head.journal_sequence,
            &head_hash,
            &ledger_public_key,
            timestamp_unix_secs,
        );
        let checkpoint = LedgerCheckpoint {
            schema: xenia_ledger::LEDGER_CHECKPOINT_SCHEMA.to_string(),
            entry_count: head.journal_sequence,
            head_hash,
            ledger_public_key,
            timestamp_unix_secs,
            signature: checkpoint_signing_key.sign(&message).to_bytes(),
        };
        let witness_bundle = CheckpointWitnessBundle::new(checkpoint)?;
        Ok(Self {
            schema: OPERATION_WAL_ANCHOR_SCHEMA.to_string(),
            head,
            witness_bundle,
        })
    }

    /// Add one independent witness countersignature to this candidate.
    pub fn sign_with_witness(
        &mut self,
        witness_signing_key: &SigningKey,
        timestamp_unix_secs: u64,
    ) -> Result<(), OperationWalAnchorError> {
        self.witness_bundle
            .sign_with(witness_signing_key, timestamp_unix_secs)?;
        Ok(())
    }

    /// Verify schema, complete head binding, expected ledger key, freshness,
    /// witness timestamp bounds, and the configured independent witness quorum.
    pub fn verify(
        &self,
        policy: &OperationWalAnchorPolicy,
        now_unix_secs: u64,
    ) -> Result<(), OperationWalAnchorError> {
        self.verify_integrity(policy)?;
        Verifier::verify_checkpoint_freshness(
            &self.witness_bundle.checkpoint,
            now_unix_secs,
            policy.freshness,
        )?;
        let maximum_witness_time =
            now_unix_secs.saturating_add(policy.freshness.max_future_skew_secs);
        if self
            .witness_bundle
            .witnesses
            .iter()
            .any(|witness| witness.timestamp_unix_secs > maximum_witness_time)
        {
            return Err(OperationWalAnchorError::WitnessFromFuture);
        }
        Ok(())
    }

    /// Verify the signature, exact WAL-head commitment, expected key and
    /// independent witness quorum, without applying a freshness limit.
    ///
    /// This is useful when comparing a retained historical anchor with a fresh
    /// successor. Freshness is applied to the successor being accepted, not to
    /// an older anchor retained precisely to detect rollback.
    pub fn verify_integrity(
        &self,
        policy: &OperationWalAnchorPolicy,
    ) -> Result<(), OperationWalAnchorError> {
        if self.schema != OPERATION_WAL_ANCHOR_SCHEMA {
            return Err(OperationWalAnchorError::UnsupportedSchema {
                schema: self.schema.clone(),
            });
        }
        if self.head.session_fingerprint != policy.session_fingerprint {
            return Err(OperationWalAnchorError::SessionIdentityChanged);
        }
        if self.head.clock_domain != policy.clock_domain {
            return Err(OperationWalAnchorError::ClockDomainChanged);
        }
        let checkpoint = &self.witness_bundle.checkpoint;
        if checkpoint.entry_count != self.head.journal_sequence
            || checkpoint.head_hash != operation_wal_head_commitment(&self.head)
        {
            return Err(OperationWalAnchorError::HeadCommitmentMismatch);
        }
        if checkpoint.ledger_public_key != policy.ledger_public_key {
            return Err(OperationWalAnchorError::LedgerKeyMismatch);
        }
        Verifier::verify_checkpoint_witness_quorum(
            &self.witness_bundle,
            &policy.trusted_witness_keys,
            policy.minimum_witness_quorum,
        )?;
        Ok(())
    }

    /// Verify that candidate is a monotonic successor of this retained anchor.
    ///
    /// This checks checkpoint signatures, key continuity, height/timestamp
    /// monotonicity, same-height fork resistance, session/clock identity, and
    /// the operation-sequence high-water mark. It does not by itself prove that
    /// the candidate extends the old WAL prefix; use
    /// verify_successor_against_journal for that local proof.
    pub fn verify_successor(
        &self,
        candidate: &Self,
        policy: &OperationWalAnchorPolicy,
        now_unix_secs: u64,
    ) -> Result<(), OperationWalAnchorError> {
        self.verify_integrity(policy)?;
        candidate.verify(policy, now_unix_secs)?;
        if self.head.session_fingerprint != candidate.head.session_fingerprint {
            return Err(OperationWalAnchorError::SessionIdentityChanged);
        }
        if self.head.clock_domain != candidate.head.clock_domain {
            return Err(OperationWalAnchorError::ClockDomainChanged);
        }
        Verifier::verify_checkpoint_monotonic(
            &self.witness_bundle.checkpoint,
            &candidate.witness_bundle.checkpoint,
        )?;
        if operation_sequence_regressed(
            self.head.last_operation_sequence,
            candidate.head.last_operation_sequence,
        ) {
            return Err(OperationWalAnchorError::OperationSequenceRegressed);
        }
        Ok(())
    }

    /// Verify a freshly retained startup anchor and its exact local WAL prefix.
    ///
    /// This is the fail-closed recovery gate: it applies freshness and witness
    /// policy before checking that the current on-disk WAL still includes the
    /// independently retained prefix.
    pub fn verify_startup(
        &self,
        journal: &DurableOperationEvidenceJournal,
        policy: &OperationWalAnchorPolicy,
        now_unix_secs: u64,
    ) -> Result<(), OperationWalAnchorError> {
        self.verify(policy, now_unix_secs)?;
        journal.verify_anchored_prefix(&self.head)?;
        Ok(())
    }

    /// Verify that this anchor's exact witnessed prefix exists in the supplied
    /// local journal and that the on-disk terminal head still matches the open
    /// writer.
    ///
    /// This validates historical signatures/quorum but does not impose the
    /// current-anchor freshness window. At startup, call verify first to enforce
    /// freshness. When advancing from an older retained anchor, verify_successor
    /// applies freshness to the new candidate while preserving the old anchor
    /// as the rollback baseline.
    pub fn verify_local_prefix(
        &self,
        journal: &DurableOperationEvidenceJournal,
        policy: &OperationWalAnchorPolicy,
    ) -> Result<(), OperationWalAnchorError> {
        self.verify_integrity(policy)?;
        journal.verify_anchored_prefix(&self.head)?;
        Ok(())
    }

    /// Verify the old anchor, its exact local prefix, and a witnessed candidate
    /// that exactly matches the current local WAL head before external
    /// compare-and-swap persistence.
    ///
    /// The caller must still durably advance the independent retention service
    /// using its own compare-and-swap or monotonic-counter semantics. This
    /// method does not claim to perform that external write.
    pub fn verify_successor_against_journal(
        &self,
        candidate: &Self,
        journal: &DurableOperationEvidenceJournal,
        policy: &OperationWalAnchorPolicy,
        now_unix_secs: u64,
    ) -> Result<(), OperationWalAnchorError> {
        self.verify_local_prefix(journal, policy)?;
        self.verify_successor(candidate, policy, now_unix_secs)?;
        if candidate.head != journal.head_candidate() {
            return Err(OperationWalAnchorError::CandidateNotCurrentJournalHead);
        }
        Ok(())
    }
}

/// Domain-separated commitment to all fields in one durable operation-WAL head.
pub fn operation_wal_head_commitment(head: &DurableOperationJournalHead) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"XENIA-OPERATION-WAL-ANCHOR-V1\0");
    hasher.update(&head.session_fingerprint);
    hasher.update(&head.clock_domain.to_be_bytes());
    hasher.update(&head.journal_sequence.to_be_bytes());
    hasher.update(&head.wal_chain_digest);
    match head.last_operation_sequence {
        Some(sequence) => {
            hasher.update(&[1]);
            hasher.update(&sequence.to_be_bytes());
        }
        None => hasher.update(&[0]),
    }
    *hasher.finalize().as_bytes()
}

fn operation_sequence_regressed(previous: Option<u64>, candidate: Option<u64>) -> bool {
    match (previous, candidate) {
        (Some(previous), Some(candidate)) => candidate < previous,
        (Some(_), None) => true,
        _ => false,
    }
}

/// Fail-closed errors from operation-WAL anchor creation and verification.
#[derive(Debug, Error)]
pub enum OperationWalAnchorError {
    /// Anchor schema is unknown.
    #[error("unsupported operation-WAL anchor schema: {schema}")]
    UnsupportedSchema {
        /// Schema label found in the bundle.
        schema: String,
    },
    /// Signed checkpoint height/head does not commit to the supplied WAL head.
    #[error("signed checkpoint does not commit to the exact operation-WAL head")]
    HeadCommitmentMismatch,
    /// Signed checkpoint key differs from the configured anchor authority.
    #[error("operation-WAL anchor signing key differs from configured trust")]
    LedgerKeyMismatch,
    /// Two anchors refer to different authenticated WAL sessions.
    #[error("operation-WAL anchor session identity changed")]
    SessionIdentityChanged,
    /// Two anchors refer to different clock domains.
    #[error("operation-WAL anchor clock domain changed")]
    ClockDomainChanged,
    /// Operation sequence regressed across otherwise monotonic checkpoints.
    #[error("operation-WAL last admitted sequence regressed")]
    OperationSequenceRegressed,
    /// A witness timestamp is beyond the configured future-skew allowance.
    #[error("operation-WAL witness timestamp is too far in the future")]
    WitnessFromFuture,
    /// Candidate is not exactly the current durable WAL head.
    #[error("candidate anchor does not match the current durable WAL head")]
    CandidateNotCurrentJournalHead,
    /// The existing signed checkpoint failed continuity verification.
    #[error(transparent)]
    Continuity(#[from] CheckpointContinuityError),
    /// The witness bundle or quorum failed verification.
    #[error(transparent)]
    Witness(#[from] CheckpointWitnessError),
    /// The durable WAL prefix check failed.
    #[error(transparent)]
    Journal(#[from] DurableOperationJournalError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use xenia_peer_core::m1_session::M1Permission;
    use xenia_peer_core::operation_evidence::{OperationContext, OperationDirection, OperationId};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(1);

    fn temp_dir() -> PathBuf {
        let id = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "xenia-operation-wal-anchor-{}-{id}",
            std::process::id()
        ))
    }

    fn cleanup(path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    fn context(session: [u8; 32]) -> OperationContext {
        OperationContext {
            session_fingerprint: session,
            lane: M1Permission::StreamFrame,
            direction: OperationDirection::HostToViewer,
            resource_digest: [2; 32],
            consent_reference_digest: [3; 32],
            policy_digest: [4; 32],
            authority_commitment_digest: Some([5; 32]),
            authority_epoch: Some(1),
        }
    }

    fn policy(
        ledger: &SigningKey,
        witnesses: &[SigningKey],
        session_fingerprint: [u8; 32],
        clock_domain: u64,
    ) -> OperationWalAnchorPolicy {
        OperationWalAnchorPolicy {
            session_fingerprint,
            clock_domain,
            ledger_public_key: ledger.verifying_key().to_bytes(),
            trusted_witness_keys: witnesses
                .iter()
                .map(|key| key.verifying_key().to_bytes())
                .collect(),
            minimum_witness_quorum: 2,
            freshness: CheckpointFreshnessPolicy {
                max_age_secs: Some(1_000),
                max_future_skew_secs: 30,
            },
        }
    }

    fn signed_anchor(
        head: DurableOperationJournalHead,
        ledger_key: &SigningKey,
        witnesses: &[SigningKey],
        timestamp: u64,
    ) -> OperationWalAnchor {
        let mut anchor = OperationWalAnchor::new(head, ledger_key, timestamp)
            .unwrap_or_else(|error| panic!("anchor creation failed: {error:?}"));
        for witness in witnesses.iter().take(2) {
            anchor
                .sign_with_witness(witness, timestamp + 1)
                .unwrap_or_else(|error| panic!("witness signing failed: {error:?}"));
        }
        anchor
    }

    fn make_journal(
        path: &Path,
        session: [u8; 32],
    ) -> DurableOperationEvidenceJournal {
        DurableOperationEvidenceJournal::open(path, session, 44)
            .unwrap_or_else(|error| panic!("journal open failed: {error:?}"))
    }

    #[test]
    fn witnessed_anchor_verifies_and_binds_every_head_field() {
        let dir = temp_dir();
        let path = dir.join("session.wal");
        let session = [1; 32];
        let ledger_key = SigningKey::from_bytes(&[11; 32]);
        let witnesses = [
            SigningKey::from_bytes(&[12; 32]),
            SigningKey::from_bytes(&[13; 32]),
        ];
        let mut journal = make_journal(&path, session);
        journal
            .admit(OperationId([1; 16]), 1, context(session), 1, [21; 32])
            .unwrap_or_else(|error| panic!("admit failed: {error:?}"));
        let anchor = signed_anchor(journal.head_candidate(), &ledger_key, &witnesses, 100);
        let policy = policy(&ledger_key, &witnesses, session, 44);
        anchor
            .verify(&policy, 110)
            .unwrap_or_else(|error| panic!("anchor verify failed: {error:?}"));
        anchor
            .verify_local_prefix(&journal, &policy)
            .unwrap_or_else(|error| panic!("local prefix verify failed: {error:?}"));

        let mut altered = anchor.clone();
        altered.head.last_operation_sequence = Some(9);
        assert!(matches!(
            altered.verify(&policy, 110),
            Err(OperationWalAnchorError::HeadCommitmentMismatch)
        ));
        drop(journal);
        cleanup(&path);
    }

    #[test]
    fn restored_valid_older_wal_is_rejected_by_newer_witnessed_anchor() {
        let dir = temp_dir();
        let path = dir.join("session.wal");
        let session = [2; 32];
        let ledger_key = SigningKey::from_bytes(&[21; 32]);
        let witnesses = [
            SigningKey::from_bytes(&[22; 32]),
            SigningKey::from_bytes(&[23; 32]),
        ];
        let first_prefix_len;
        let anchor;
        {
            let mut journal = make_journal(&path, session);
            journal
                .admit(OperationId([2; 16]), 1, context(session), 1, [31; 32])
                .unwrap();
            first_prefix_len = fs::metadata(&path)
                .unwrap_or_else(|error| panic!("metadata failed: {error}"))
                .len();
            journal
                .admit(OperationId([3; 16]), 2, context(session), 2, [32; 32])
                .unwrap();
            anchor = signed_anchor(journal.head_candidate(), &ledger_key, &witnesses, 100);
        }
        let truncated = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap_or_else(|error| panic!("WAL open failed: {error}"));
        truncated
            .set_len(first_prefix_len)
            .unwrap_or_else(|error| panic!("truncate failed: {error}"));
        truncated
            .sync_all()
            .unwrap_or_else(|error| panic!("truncate sync failed: {error}"));
        drop(truncated);

        let restored = make_journal(&path, session);
        let policy = policy(&ledger_key, &witnesses, session, 44);
        anchor
            .verify(&policy, 110)
            .unwrap_or_else(|error| panic!("retained anchor invalid: {error:?}"));
        assert!(matches!(
            anchor.verify_local_prefix(&restored, &policy),
            Err(OperationWalAnchorError::Journal(
                DurableOperationJournalError::AnchorAheadOfJournal { .. }
            ))
        ));
        drop(restored);
        cleanup(&path);
    }

    #[test]
    fn witnessed_successor_requires_old_prefix_and_current_candidate_head() {
        let dir = temp_dir();
        let path = dir.join("session.wal");
        let session = [4; 32];
        let ledger_key = SigningKey::from_bytes(&[41; 32]);
        let witnesses = [
            SigningKey::from_bytes(&[42; 32]),
            SigningKey::from_bytes(&[43; 32]),
        ];
        let mut journal = make_journal(&path, session);
        journal
            .admit(OperationId([4; 16]), 1, context(session), 1, [51; 32])
            .unwrap();
        let previous = signed_anchor(journal.head_candidate(), &ledger_key, &witnesses, 100);
        journal
            .mark_attempted(OperationId([4; 16]), 2, [52; 32])
            .unwrap();
        journal
            .mark_committed(OperationId([4; 16]), 3, [53; 32])
            .unwrap();
        let candidate = signed_anchor(journal.head_candidate(), &ledger_key, &witnesses, 1_990);
        let policy = policy(&ledger_key, &witnesses, session, 44);
        assert!(matches!(
            previous.verify_startup(&journal, &policy, 2_000),
            Err(OperationWalAnchorError::Continuity(
                CheckpointContinuityError::CheckpointTooOld { .. }
            ))
        ));
        previous
            .verify_successor_against_journal(&candidate, &journal, &policy, 2_000)
            .unwrap_or_else(|error| panic!("successor verification failed: {error:?}"));

        let mut stale_candidate = candidate.clone();
        stale_candidate.head.wal_chain_digest = [99; 32];
        assert!(matches!(
            previous.verify_successor_against_journal(
                &stale_candidate,
                &journal,
                &policy,
                2_000
            ),
            Err(OperationWalAnchorError::HeadCommitmentMismatch)
        ));
        drop(journal);
        cleanup(&path);
    }

    #[test]
    fn anchor_quorum_freshness_and_key_policy_fail_closed() {
        let session = [6; 32];
        let ledger_key = SigningKey::from_bytes(&[61; 32]);
        let witness_a = SigningKey::from_bytes(&[62; 32]);
        let witness_b = SigningKey::from_bytes(&[63; 32]);
        let witness_c = SigningKey::from_bytes(&[64; 32]);
        let witnesses = [witness_a.clone(), witness_b.clone()];
        let empty = DurableOperationJournalHead {
            session_fingerprint: session,
            clock_domain: 44,
            journal_sequence: 0,
            wal_chain_digest: [0; 32],
            last_operation_sequence: None,
        };
        let anchor = signed_anchor(empty, &ledger_key, &witnesses, 100);
        let policy = policy(&ledger_key, &witnesses, session, 44);
        assert!(matches!(
            anchor.verify(&policy, 2_000),
            Err(OperationWalAnchorError::Continuity(
                CheckpointContinuityError::CheckpointTooOld { .. }
            ))
        ));

        let mut one_witness = OperationWalAnchor::new(empty, &ledger_key, 100).unwrap();
        one_witness.sign_with_witness(&witness_a, 101).unwrap();
        assert!(matches!(
            one_witness.verify(&policy, 110),
            Err(OperationWalAnchorError::Witness(
                CheckpointWitnessError::QuorumNotMet { .. }
            ))
        ));

        let mut untrusted = OperationWalAnchor::new(empty, &ledger_key, 100).unwrap();
        untrusted.sign_with_witness(&witness_a, 101).unwrap();
        untrusted.sign_with_witness(&witness_c, 101).unwrap();
        assert!(matches!(
            untrusted.verify(&policy, 110),
            Err(OperationWalAnchorError::Witness(
                CheckpointWitnessError::UntrustedWitness
            ))
        ));

        let wrong_key_policy = OperationWalAnchorPolicy {
            ledger_public_key: SigningKey::from_bytes(&[99; 32])
                .verifying_key()
                .to_bytes(),
            ..policy.clone()
        };
        assert!(matches!(
            anchor.verify(&wrong_key_policy, 110),
            Err(OperationWalAnchorError::LedgerKeyMismatch)
        ));
    }

    #[test]
    fn file_mutation_after_open_is_detected_by_prefix_verification() {
        use std::io::{Seek, SeekFrom, Write};

        let dir = temp_dir();
        let path = dir.join("session.wal");
        let session = [5; 32];
        let ledger_key = SigningKey::from_bytes(&[51; 32]);
        let witnesses = [
            SigningKey::from_bytes(&[52; 32]),
            SigningKey::from_bytes(&[53; 32]),
        ];
        let mut journal = make_journal(&path, session);
        journal
            .admit(OperationId([5; 16]), 1, context(session), 1, [61; 32])
            .unwrap();
        let anchor = signed_anchor(journal.head_candidate(), &ledger_key, &witnesses, 100);
        let policy = policy(&ledger_key, &witnesses, session, 44);

        let mut tampered = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap_or_else(|error| panic!("WAL mutation open failed: {error}"));
        tampered
            .seek(SeekFrom::Start(8))
            .unwrap_or_else(|error| panic!("WAL seek failed: {error}"));
        tampered
            .write_all(&[0xff])
            .unwrap_or_else(|error| panic!("WAL mutation write failed: {error}"));
        tampered
            .sync_all()
            .unwrap_or_else(|error| panic!("WAL mutation sync failed: {error}"));
        drop(tampered);

        assert!(matches!(
            anchor.verify_local_prefix(&journal, &policy),
            Err(OperationWalAnchorError::Journal(
                DurableOperationJournalError::CorruptRecord { .. }
            ))
        ));
        drop(journal);
        cleanup(&path);
    }

    #[test]
    fn successor_rejects_session_clock_and_operation_sequence_rollback() {
        let ledger_key = SigningKey::from_bytes(&[71; 32]);
        let witnesses = [
            SigningKey::from_bytes(&[72; 32]),
            SigningKey::from_bytes(&[73; 32]),
        ];
        let policy = policy(&ledger_key, &witnesses, [7; 32], 44);
        let base = DurableOperationJournalHead {
            session_fingerprint: [7; 32],
            clock_domain: 44,
            journal_sequence: 4,
            wal_chain_digest: [74; 32],
            last_operation_sequence: Some(8),
        };
        let previous = signed_anchor(base, &ledger_key, &witnesses, 100);

        let mut changed_session = base;
        changed_session.session_fingerprint = [8; 32];
        changed_session.journal_sequence = 5;
        changed_session.wal_chain_digest = [75; 32];
        let session_candidate = signed_anchor(changed_session, &ledger_key, &witnesses, 110);
        assert!(matches!(
            previous.verify_successor(&session_candidate, &policy, 120),
            Err(OperationWalAnchorError::SessionIdentityChanged)
        ));

        let mut changed_clock = base;
        changed_clock.clock_domain = 45;
        changed_clock.journal_sequence = 5;
        changed_clock.wal_chain_digest = [76; 32];
        let clock_candidate = signed_anchor(changed_clock, &ledger_key, &witnesses, 110);
        assert!(matches!(
            previous.verify_successor(&clock_candidate, &policy, 120),
            Err(OperationWalAnchorError::ClockDomainChanged)
        ));

        let mut regressed_operation = base;
        regressed_operation.journal_sequence = 5;
        regressed_operation.wal_chain_digest = [77; 32];
        regressed_operation.last_operation_sequence = Some(7);
        let rollback_candidate =
            signed_anchor(regressed_operation, &ledger_key, &witnesses, 110);
        assert!(matches!(
            previous.verify_successor(&rollback_candidate, &policy, 120),
            Err(OperationWalAnchorError::OperationSequenceRegressed)
        ));
    }
}
