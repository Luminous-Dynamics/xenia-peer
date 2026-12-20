// Copyright (c) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signed, monotonic checkpoints for the durable operation WAL.
//!
//! The WAL's local BLAKE3 chain detects accidental corruption and broken
//! interior links. It cannot detect replacement with an older valid prefix or
//! a fully rewritten journal. This module defines the separate checkpoint
//! protocol required for rollback detection.
//!
//! A signature proves who authorized a checkpoint, not that it is fresh. The
//! MonotonicJournalAnchorStore MUST live in a different trust/failure domain
//! from the WAL: for example a remote witness with atomic compare-and-advance,
//! a TPM monotonic NV index, or a quorum of independent witnesses.
//!
//! Startup accepts a journal only when its recovered head exactly matches the
//! stored checkpoint. An unanchored suffix is rejected rather than silently
//! adopted. This strict v0.1 rule intentionally sacrifices availability after
//! a crash between WAL sync and checkpoint commit; recovery must reconcile
//! against the last anchored prefix before mutations resume.

use std::collections::HashMap;
use std::sync::Mutex;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::operation_evidence_wal::DurableOperationJournalHead;

/// Checkpoint schema version.
pub const JOURNAL_ANCHOR_SCHEMA_VERSION: u16 = 1;
const JOURNAL_ANCHOR_DOMAIN: &[u8] = b"XENIA-OPERATION-WAL-ANCHOR-V1\0";

/// Signed, payload-free statement about one durable operation-journal head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalAnchorStatement {
    /// Checkpoint schema version.
    pub schema_version: u16,
    /// Stable identity assigned to this journal by the independent anchor service.
    pub journal_id: [u8; 16],
    /// Authenticated Xenia session bound to this journal.
    pub session_fingerprint: [u8; 32],
    /// Monotonic clock domain recorded by the WAL.
    pub clock_domain: u64,
    /// Durable WAL record sequence at this checkpoint.
    pub journal_sequence: u64,
    /// BLAKE3 hash-chain digest at this exact WAL sequence.
    pub wal_chain_digest: [u8; 32],
    /// Highest admitted operation sequence at this checkpoint.
    pub last_operation_sequence: Option<u64>,
    /// Digest of the preceding signed checkpoint, or all zeroes for genesis.
    pub previous_checkpoint_digest: [u8; 32],
    /// Identifier of the Ed25519 signer.
    pub signer_key_id: [u8; 16],
}

impl JournalAnchorStatement {
    /// Canonical fixed-width signing representation. This deliberately avoids
    /// serde/bincode version coupling at the security boundary.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(JOURNAL_ANCHOR_DOMAIN.len() + 155);
        bytes.extend_from_slice(JOURNAL_ANCHOR_DOMAIN);
        bytes.extend_from_slice(&self.schema_version.to_le_bytes());
        bytes.extend_from_slice(&self.journal_id);
        bytes.extend_from_slice(&self.session_fingerprint);
        bytes.extend_from_slice(&self.clock_domain.to_le_bytes());
        bytes.extend_from_slice(&self.journal_sequence.to_le_bytes());
        bytes.extend_from_slice(&self.wal_chain_digest);
        match self.last_operation_sequence {
            Some(sequence) => {
                bytes.push(1);
                bytes.extend_from_slice(&sequence.to_le_bytes());
            }
            None => {
                bytes.push(0);
                bytes.extend_from_slice(&0_u64.to_le_bytes());
            }
        }
        bytes.extend_from_slice(&self.previous_checkpoint_digest);
        bytes.extend_from_slice(&self.signer_key_id);
        bytes
    }
}

/// Signed checkpoint stored by an independent monotonic witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedJournalAnchor {
    /// Signed checkpoint fields.
    pub statement: JournalAnchorStatement,
    /// Ed25519 signature over the canonical statement bytes.
    pub signature: [u8; 64],
}

impl SignedJournalAnchor {
    /// Domain-separated digest identifying this exact signed checkpoint.
    pub fn checkpoint_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"XENIA-OPERATION-WAL-ANCHOR-DIGEST-V1\0");
        hasher.update(&self.statement.canonical_bytes());
        hasher.update(&self.signature);
        *hasher.finalize().as_bytes()
    }
}

/// Errors returned by an external monotonic anchor store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalAnchorStoreError {
    /// The independent anchor service or protected storage is unavailable.
    Unavailable,
    /// Another writer advanced the checkpoint after this writer loaded it.
    StaleWriter,
    /// The store rejected a non-monotonic or incorrectly chained update.
    InvalidAdvance,
}

/// Atomic interface implemented by an independent rollback-resistant witness.
///
/// Implementations MUST atomically compare the current checkpoint digest with
/// expected_checkpoint_digest and advance to next. They MUST reject sequence
/// regression, same-sequence digest changes, journal identity changes, and a
/// broken previous_checkpoint_digest link. A normal file beside the WAL does
/// not satisfy the independent failure-domain requirement.
pub trait MonotonicJournalAnchorStore: Send + Sync {
    /// Load the latest signed checkpoint for journal_id.
    fn load(
        &self,
        journal_id: [u8; 16],
    ) -> Result<Option<SignedJournalAnchor>, JournalAnchorStoreError>;

    /// Atomically compare-and-advance the latest checkpoint. None means that
    /// no checkpoint has ever been committed for this journal.
    fn compare_and_advance(
        &self,
        journal_id: [u8; 16],
        expected_checkpoint_digest: Option<[u8; 32]>,
        next: SignedJournalAnchor,
    ) -> Result<(), JournalAnchorStoreError>;
}

/// Verified startup state that authorizes exactly one subsequent checkpoint
/// advance. Private fields and non-Clone ownership prevent callers from
/// manufacturing or reusing a stale authorization token.
#[derive(Debug)]
pub struct VerifiedJournalAnchor {
    journal_id: [u8; 16],
    session_fingerprint: [u8; 32],
    clock_domain: u64,
    journal_sequence: u64,
    wal_chain_digest: [u8; 32],
    last_operation_sequence: Option<u64>,
    previous_checkpoint_digest: Option<[u8; 32]>,
    signer_key_id: [u8; 16],
}

impl VerifiedJournalAnchor {
    /// Check whether this token authorizes exactly the supplied recovered WAL head.
    pub(crate) fn matches_head(&self, head: DurableOperationJournalHead) -> bool {
        self.session_fingerprint == head.session_fingerprint()
            && self.clock_domain == head.clock_domain()
            && self.journal_sequence == head.journal_sequence()
            && self.wal_chain_digest == head.wal_chain_digest()
            && self.last_operation_sequence == head.last_operation_sequence()
    }
}

/// Fail-closed verification and advancement errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalAnchorError {
    /// The checkpoint uses an unsupported schema.
    UnsupportedSchema,
    /// The Ed25519 signature does not verify under the configured key.
    InvalidSignature,
    /// The checkpoint signer key does not match the configured key.
    SignerKeyMismatch,
    /// The checkpoint belongs to another journal.
    JournalIdentityMismatch,
    /// The checkpoint belongs to another session.
    SessionIdentityMismatch,
    /// The checkpoint belongs to another clock domain.
    ClockDomainMismatch,
    /// The WAL is shorter than the last trusted checkpoint.
    RollbackDetected {
        /// Highest sequence held by the independent anchor.
        anchored_sequence: u64,
        /// Sequence recovered from the local WAL.
        observed_sequence: u64,
    },
    /// The WAL contains records beyond the last trusted checkpoint.
    UnanchoredTail {
        /// Last trusted sequence.
        anchored_sequence: u64,
        /// Local WAL sequence.
        observed_sequence: u64,
    },
    /// The sequence matches the anchor but the local WAL digest differs.
    ForkOrTamperDetected,
    /// Operation-sequence high-water mark differs from the checkpoint.
    OperationSequenceMismatch,
    /// A new checkpoint did not strictly advance the WAL sequence.
    NonMonotonicJournalSequence,
    /// The operation sequence regressed relative to the prior checkpoint.
    OperationSequenceRegression,
    /// The supplied head belongs to another verified journal context.
    VerifiedContextMismatch,
    /// The journal has no checkpoint although its WAL is non-empty.
    MissingAnchor,
    /// The anchor store rejected the expected compare-and-advance.
    Store(JournalAnchorStoreError),
}

/// Derive a stable, non-secret key identifier from an Ed25519 public key.
pub fn anchor_signer_key_id(verifying_key: &VerifyingKey) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"XENIA-OPERATION-WAL-ANCHOR-KEY-ID-V1\0");
    hasher.update(&verifying_key.to_bytes());
    let digest = hasher.finalize();
    let mut key_id = [0_u8; 16];
    key_id.copy_from_slice(&digest.as_bytes()[..16]);
    key_id
}

/// Sign one exact WAL head. This creates a candidate; it is not durable until
/// an independent monotonic store has committed it.
pub fn sign_journal_anchor(
    journal_id: [u8; 16],
    head: DurableOperationJournalHead,
    previous_checkpoint_digest: [u8; 32],
    signing_key: &SigningKey,
) -> SignedJournalAnchor {
    let verifying_key = signing_key.verifying_key();
    let statement = JournalAnchorStatement {
        schema_version: JOURNAL_ANCHOR_SCHEMA_VERSION,
        journal_id,
        session_fingerprint: head.session_fingerprint(),
        clock_domain: head.clock_domain(),
        journal_sequence: head.journal_sequence(),
        wal_chain_digest: head.wal_chain_digest(),
        last_operation_sequence: head.last_operation_sequence(),
        previous_checkpoint_digest,
        signer_key_id: anchor_signer_key_id(&verifying_key),
    };
    let signature = signing_key.sign(&statement.canonical_bytes()).to_bytes();
    SignedJournalAnchor {
        statement,
        signature,
    }
}

/// Verify a stored checkpoint against the current WAL head before reopening
/// mutation admission. Strict v0.1 requires an exact sequence and digest match;
/// unanchored suffixes are not silently accepted.
pub fn verify_startup_anchor(
    store: &dyn MonotonicJournalAnchorStore,
    journal_id: [u8; 16],
    head: DurableOperationJournalHead,
    verifying_key: &VerifyingKey,
) -> Result<VerifiedJournalAnchor, JournalAnchorError> {
    let checkpoint = store.load(journal_id).map_err(JournalAnchorError::Store)?;
    let signer_key_id = anchor_signer_key_id(verifying_key);
    let Some(checkpoint) = checkpoint else {
        if head.journal_sequence() == 0
            && head.wal_chain_digest() == [0; 32]
            && head.last_operation_sequence().is_none()
        {
            return Ok(VerifiedJournalAnchor {
                journal_id,
                session_fingerprint: head.session_fingerprint(),
                clock_domain: head.clock_domain(),
                journal_sequence: 0,
                wal_chain_digest: [0; 32],
                last_operation_sequence: None,
                previous_checkpoint_digest: None,
                signer_key_id,
            });
        }
        return Err(JournalAnchorError::MissingAnchor);
    };

    verify_checkpoint_signature(&checkpoint, verifying_key)?;
    let statement = checkpoint.statement;
    if statement.journal_id != journal_id {
        return Err(JournalAnchorError::JournalIdentityMismatch);
    }
    if statement.session_fingerprint != head.session_fingerprint() {
        return Err(JournalAnchorError::SessionIdentityMismatch);
    }
    if statement.clock_domain != head.clock_domain() {
        return Err(JournalAnchorError::ClockDomainMismatch);
    }
    if head.journal_sequence() < statement.journal_sequence {
        return Err(JournalAnchorError::RollbackDetected {
            anchored_sequence: statement.journal_sequence,
            observed_sequence: head.journal_sequence(),
        });
    }
    if head.journal_sequence() > statement.journal_sequence {
        return Err(JournalAnchorError::UnanchoredTail {
            anchored_sequence: statement.journal_sequence,
            observed_sequence: head.journal_sequence(),
        });
    }
    if head.wal_chain_digest() != statement.wal_chain_digest {
        return Err(JournalAnchorError::ForkOrTamperDetected);
    }
    if head.last_operation_sequence() != statement.last_operation_sequence {
        return Err(JournalAnchorError::OperationSequenceMismatch);
    }
    Ok(VerifiedJournalAnchor {
        journal_id,
        session_fingerprint: head.session_fingerprint(),
        clock_domain: head.clock_domain(),
        journal_sequence: head.journal_sequence(),
        wal_chain_digest: head.wal_chain_digest(),
        last_operation_sequence: head.last_operation_sequence(),
        previous_checkpoint_digest: Some(checkpoint.checkpoint_digest()),
        signer_key_id,
    })
}

/// Commit a strictly newer WAL head through the independent monotonic witness.
///
/// The returned token authorizes a later checkpoint advance from the newly
/// committed head. A caller MUST persist each WAL stage and commit its anchor
/// before crossing the next irreversible effect boundary.
pub fn advance_verified_anchor(
    store: &dyn MonotonicJournalAnchorStore,
    verified: &VerifiedJournalAnchor,
    next_head: DurableOperationJournalHead,
    signing_key: &SigningKey,
) -> Result<(SignedJournalAnchor, VerifiedJournalAnchor), JournalAnchorError> {
    if next_head.session_fingerprint() != verified.session_fingerprint {
        return Err(JournalAnchorError::SessionIdentityMismatch);
    }
    if next_head.clock_domain() != verified.clock_domain {
        return Err(JournalAnchorError::ClockDomainMismatch);
    }
    if anchor_signer_key_id(&signing_key.verifying_key()) != verified.signer_key_id {
        return Err(JournalAnchorError::SignerKeyMismatch);
    }
    if next_head.journal_sequence() < verified.journal_sequence {
        return Err(JournalAnchorError::NonMonotonicJournalSequence);
    }
    if next_head.journal_sequence() == verified.journal_sequence {
        let is_genesis = verified.previous_checkpoint_digest.is_none()
            && verified.journal_sequence == 0
            && verified.wal_chain_digest == [0; 32]
            && verified.last_operation_sequence.is_none()
            && next_head.journal_sequence() == 0
            && next_head.wal_chain_digest() == [0; 32]
            && next_head.last_operation_sequence().is_none();
        if !is_genesis {
            return Err(JournalAnchorError::NonMonotonicJournalSequence);
        }
    }
    match (verified.last_operation_sequence, next_head.last_operation_sequence()) {
        (Some(previous), Some(next)) if next < previous => {
            return Err(JournalAnchorError::OperationSequenceRegression);
        }
        (Some(_), None) => return Err(JournalAnchorError::OperationSequenceRegression),
        _ => {}
    }

    let previous_digest = verified.previous_checkpoint_digest.unwrap_or([0; 32]);
    let checkpoint = sign_journal_anchor(
        verified.journal_id,
        next_head,
        previous_digest,
        signing_key,
    );
    store
        .compare_and_advance(
            verified.journal_id,
            verified.previous_checkpoint_digest,
            checkpoint,
        )
        .map_err(JournalAnchorError::Store)?;
    let next_verified = VerifiedJournalAnchor {
        journal_id: verified.journal_id,
        session_fingerprint: next_head.session_fingerprint(),
        clock_domain: next_head.clock_domain(),
        journal_sequence: next_head.journal_sequence(),
        wal_chain_digest: next_head.wal_chain_digest(),
        last_operation_sequence: next_head.last_operation_sequence(),
        previous_checkpoint_digest: Some(checkpoint.checkpoint_digest()),
        signer_key_id: verified.signer_key_id,
    };
    Ok((checkpoint, next_verified))
}

/// Verify the signature and canonical signer binding for a stored checkpoint.
pub fn verify_checkpoint_signature(
    checkpoint: &SignedJournalAnchor,
    verifying_key: &VerifyingKey,
) -> Result<(), JournalAnchorError> {
    if checkpoint.statement.schema_version != JOURNAL_ANCHOR_SCHEMA_VERSION {
        return Err(JournalAnchorError::UnsupportedSchema);
    }
    if checkpoint.statement.signer_key_id != anchor_signer_key_id(verifying_key) {
        return Err(JournalAnchorError::SignerKeyMismatch);
    }
    let signature = Signature::from_bytes(&checkpoint.signature);
    verifying_key
        .verify(&checkpoint.statement.canonical_bytes(), &signature)
        .map_err(|_| JournalAnchorError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemoryAnchorStore {
        checkpoints: Mutex<HashMap<[u8; 16], SignedJournalAnchor>>,
    }

    impl MonotonicJournalAnchorStore for MemoryAnchorStore {
        fn load(
            &self,
            journal_id: [u8; 16],
        ) -> Result<Option<SignedJournalAnchor>, JournalAnchorStoreError> {
            Ok(self
                .checkpoints
                .lock()
                .unwrap_or_else(|_| panic!("anchor store poisoned"))
                .get(&journal_id)
                .copied())
        }

        fn compare_and_advance(
            &self,
            journal_id: [u8; 16],
            expected_checkpoint_digest: Option<[u8; 32]>,
            next: SignedJournalAnchor,
        ) -> Result<(), JournalAnchorStoreError> {
            let mut checkpoints = self
                .checkpoints
                .lock()
                .unwrap_or_else(|_| panic!("anchor store poisoned"));
            let current = checkpoints.get(&journal_id).copied();
            let current_digest = current.map(|checkpoint| checkpoint.checkpoint_digest());
            if current_digest != expected_checkpoint_digest {
                return Err(JournalAnchorStoreError::StaleWriter);
            }
            if next.statement.journal_id != journal_id
                || next.statement.previous_checkpoint_digest != current_digest.unwrap_or([0; 32])
            {
                return Err(JournalAnchorStoreError::InvalidAdvance);
            }
            if let Some(current) = current
                && next.statement.journal_sequence <= current.statement.journal_sequence
            {
                return Err(JournalAnchorStoreError::InvalidAdvance);
            }
            checkpoints.insert(journal_id, next);
            Ok(())
        }
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn head(
        sequence: u64,
        digest: u8,
        operation_sequence: Option<u64>,
    ) -> DurableOperationJournalHead {
        DurableOperationJournalHead::for_test(
            [1; 32],
            9,
            sequence,
            [digest; 32],
            operation_sequence,
        )
    }

    #[test]
    fn empty_journal_can_start_without_an_anchor() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let verified = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("empty journal verification failed: {error:?}"));
        assert_eq!(verified.journal_sequence, 0);
    }

    #[test]
    fn checkpoint_is_signed_and_bound_to_exact_wal_head() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let initial = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis verification failed: {error:?}"));
        let (checkpoint, _) =
            advance_verified_anchor(&store, &initial, head(1, 1, Some(1)), &key)
                .unwrap_or_else(|error| panic!("checkpoint advance failed: {error:?}"));
        verify_checkpoint_signature(&checkpoint, &key.verifying_key())
            .unwrap_or_else(|error| panic!("signature failed: {error:?}"));
        let restored = verify_startup_anchor(&store, [3; 16], head(1, 1, Some(1)), &key.verifying_key())
            .unwrap_or_else(|error| panic!("startup verify failed: {error:?}"));
        assert_eq!(restored.journal_sequence, 1);
    }

    #[test]
    fn old_valid_wal_prefix_is_rejected_as_rollback() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let genesis = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis verify failed: {error:?}"));
        advance_verified_anchor(&store, &genesis, head(2, 2, Some(2)), &key)
            .unwrap_or_else(|error| panic!("anchor advance failed: {error:?}"));
        assert_eq!(
            verify_startup_anchor(&store, [3; 16], head(1, 1, Some(1)), &key.verifying_key()).err(),
            Some(JournalAnchorError::RollbackDetected {
                anchored_sequence: 2,
                observed_sequence: 1,
            })
        );
    }

    #[test]
    fn unanchored_suffix_is_rejected_instead_of_silently_adopted() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let genesis = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis verify failed: {error:?}"));
        advance_verified_anchor(&store, &genesis, head(1, 1, Some(1)), &key)
            .unwrap_or_else(|error| panic!("anchor advance failed: {error:?}"));
        assert_eq!(
            verify_startup_anchor(&store, [3; 16], head(2, 2, Some(2)), &key.verifying_key()).err(),
            Some(JournalAnchorError::UnanchoredTail {
                anchored_sequence: 1,
                observed_sequence: 2,
            })
        );
    }

    #[test]
    fn same_sequence_with_different_digest_is_a_fork() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let genesis = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis verify failed: {error:?}"));
        advance_verified_anchor(&store, &genesis, head(1, 1, Some(1)), &key)
            .unwrap_or_else(|error| panic!("anchor advance failed: {error:?}"));
        assert_eq!(
            verify_startup_anchor(&store, [3; 16], head(1, 99, Some(1)), &key.verifying_key()).err(),
            Some(JournalAnchorError::ForkOrTamperDetected)
        );
    }

    #[test]
    fn signature_tampering_is_rejected() {
        let key = signing_key();
        let mut checkpoint = sign_journal_anchor([3; 16], head(1, 1, Some(1)), [0; 32], &key);
        checkpoint.signature[0] ^= 0x80;
        assert_eq!(
            verify_checkpoint_signature(&checkpoint, &key.verifying_key()),
            Err(JournalAnchorError::InvalidSignature)
        );
    }

    #[test]
    fn wrong_journal_identity_is_rejected() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let genesis = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis verify failed: {error:?}"));
        advance_verified_anchor(&store, &genesis, head(1, 1, Some(1)), &key)
            .unwrap_or_else(|error| panic!("anchor advance failed: {error:?}"));
        assert_eq!(
            verify_startup_anchor(&store, [4; 16], head(1, 1, Some(1)), &key.verifying_key()).err(),
            Some(JournalAnchorError::JournalIdentityMismatch)
        );
    }

    #[test]
    fn stale_competing_writer_cannot_overwrite_new_checkpoint() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let genesis_a = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis A failed: {error:?}"));
        let genesis_b = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis B failed: {error:?}"));
        advance_verified_anchor(&store, &genesis_a, head(1, 1, Some(1)), &key)
            .unwrap_or_else(|error| panic!("writer A failed: {error:?}"));
        assert_eq!(
            advance_verified_anchor(&store, &genesis_b, head(1, 2, Some(1)), &key).err(),
            Some(JournalAnchorError::Store(JournalAnchorStoreError::StaleWriter))
        );
    }

    #[test]
    fn signer_cannot_change_without_explicit_key_rotation() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let other_key = SigningKey::from_bytes(&[8; 32]);
        let genesis = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis failed: {error:?}"));
        assert_eq!(
            advance_verified_anchor(&store, &genesis, head(1, 1, Some(1)), &other_key).err(),
            Some(JournalAnchorError::SignerKeyMismatch)
        );
    }

    #[test]
    fn operation_sequence_cannot_regress_across_checkpoints() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let genesis = verify_startup_anchor(&store, [3; 16], head(0, 0, None), &key.verifying_key())
            .unwrap_or_else(|error| panic!("genesis failed: {error:?}"));
        let (_, verified) =
            advance_verified_anchor(&store, &genesis, head(1, 1, Some(10)), &key)
                .unwrap_or_else(|error| panic!("first advance failed: {error:?}"));
        assert_eq!(
            advance_verified_anchor(&store, &verified, head(2, 2, Some(9)), &key).err(),
            Some(JournalAnchorError::OperationSequenceRegression)
        );
    }
    #[test]
    fn empty_wal_requires_an_explicit_signed_genesis_checkpoint() {
        let store = MemoryAnchorStore::default();
        let key = signing_key();
        let journal_id = [31; 16];
        let genesis = verify_startup_anchor(
            &store,
            journal_id,
            head(0, 0, None),
            &key.verifying_key(),
        )
        .unwrap_or_else(|error| panic!("empty journal verify failed: {error:?}"));
        let (checkpoint, _) = advance_verified_anchor(
            &store,
            &genesis,
            head(0, 0, None),
            &key,
        )
        .unwrap_or_else(|error| panic!("genesis checkpoint failed: {error:?}"));
        assert_eq!(checkpoint.statement.journal_sequence, 0);
        let restored = verify_startup_anchor(
            &store,
            journal_id,
            head(0, 0, None),
            &key.verifying_key(),
        )
        .unwrap_or_else(|error| panic!("anchored genesis verify failed: {error:?}"));
        assert_eq!(restored.previous_checkpoint_digest, Some(checkpoint.checkpoint_digest()));
    }

    #[test]
    fn anchored_wal_recovery_requires_checkpoint_before_and_after_unknown_recovery() {
        use crate::m1_session::M1Permission;
        use crate::operation_evidence::{OperationContext, OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::{DurableOperationEvidenceJournal, DurableOperationJournalError};

        let path = std::env::temp_dir().join(format!(
            "xenia-anchored-wal-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let journal_id = [33; 16];
        let session = [34; 32];
        let key = signing_key();
        let context = OperationContext {
            session_fingerprint: session,
            lane: M1Permission::InjectInput,
            direction: OperationDirection::ViewerToHost,
            resource_digest: [35; 32],
            consent_reference_digest: [36; 32],
            policy_digest: [37; 32],
            authority_commitment_digest: Some([38; 32]),
            authority_epoch: Some(7),
        };
        let first_id = OperationId([41; 16]);
        let second_id = OperationId([42; 16]);
        {
            let mut writer = DurableOperationEvidenceJournal::open(&path, session, 100)
                .unwrap_or_else(|error| panic!("initial WAL open failed: {error:?}"));
            writer
                .admit(first_id, 1, context, 1, [51; 32])
                .unwrap_or_else(|error| panic!("first admission failed: {error:?}"));
            writer
                .mark_attempted(first_id, 2, [52; 32])
                .unwrap_or_else(|error| panic!("first attempt failed: {error:?}"));
            let store = MemoryAnchorStore::default();
            let initial_head = writer.head_candidate();
            let initial_checkpoint = sign_journal_anchor(journal_id, initial_head, [0; 32], &key);
            store
                .compare_and_advance(journal_id, None, initial_checkpoint)
                .unwrap_or_else(|error| panic!("initial checkpoint store failed: {error:?}"));
            drop(writer);

            let mut reopened = DurableOperationEvidenceJournal::open_unrecovered(&path, session, 100)
                .unwrap_or_else(|error| panic!("unrecovered WAL open failed: {error:?}"));
            assert_eq!(
                reopened
                    .admit(second_id, 2, context, 3, [53; 32])
                    .err(),
                Some(DurableOperationJournalError::RecoveryNotCompleted)
            );

            let verified = verify_startup_anchor(
                &store,
                journal_id,
                reopened.head_candidate(),
                &key.verifying_key(),
            )
            .unwrap_or_else(|error| panic!("startup checkpoint verification failed: {error:?}"));
            reopened
                .acknowledge_anchor_checkpoint(&verified)
                .unwrap_or_else(|error| panic!("startup checkpoint acknowledgement failed: {error:?}"));
            reopened
                .recover_interrupted_attempts()
                .unwrap_or_else(|error| panic!("interrupted attempt recovery failed: {error:?}"));
            assert_eq!(
                reopened.snapshot(first_id).unwrap().state,
                OperationState::Unknown
            );
            assert_eq!(
                reopened.admit(second_id, 2, context, 4, [54; 32]).err(),
                Some(DurableOperationJournalError::AnchorCheckpointRequired)
            );

            let (_, after_recovery) = advance_verified_anchor(
                &store,
                &verified,
                reopened.head_candidate(),
                &key,
            )
            .unwrap_or_else(|error| panic!("recovery checkpoint advance failed: {error:?}"));
            reopened
                .acknowledge_anchor_checkpoint(&after_recovery)
                .unwrap_or_else(|error| panic!("recovery checkpoint acknowledgement failed: {error:?}"));

            reopened
                .admit(second_id, 2, context, 4, [54; 32])
                .unwrap_or_else(|error| panic!("second admission failed: {error:?}"));
            assert_eq!(
                reopened.mark_attempted(second_id, 5, [55; 32]).err(),
                Some(DurableOperationJournalError::AnchorCheckpointRequired)
            );

            let (_, after_admission) = advance_verified_anchor(
                &store,
                &after_recovery,
                reopened.head_candidate(),
                &key,
            )
            .unwrap_or_else(|error| panic!("admission checkpoint advance failed: {error:?}"));
            reopened
                .acknowledge_anchor_checkpoint(&after_admission)
                .unwrap_or_else(|error| panic!("admission checkpoint acknowledgement failed: {error:?}"));
            reopened
                .mark_attempted(second_id, 5, [55; 32])
                .unwrap_or_else(|error| panic!("attempt after checkpoint failed: {error:?}"));
            assert_eq!(reopened.snapshot(second_id).unwrap().state, OperationState::Attempted);
        }
        let _ = std::fs::remove_file(&path);
        let lock_path = path.with_extension("wal.lock");
        let _ = std::fs::remove_file(lock_path);
    }

}
