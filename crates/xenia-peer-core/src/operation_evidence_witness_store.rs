// Copyright (c) 2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Stateful, rollback-resistant witnesses for operation-WAL checkpoints.
//!
//! The stateless witness-bundle helper in operation_evidence_checkpoint
//! verifies cryptographic signatures. It cannot, by itself, prevent one
//! witness key from signing two different successors of the same predecessor.
//! A production witness must load its own retained head and durably compare
//! and swap that head before releasing a signature.
//!
//! The storage trait below is the production boundary. Its implementation
//! must authenticate callers, persist state atomically, and reside outside
//! the operation-WAL host's failure domain. The in-memory store in this file
//! is test-only and is not a production trust anchor.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::operation_evidence_checkpoint::{
    OperationJournalCheckpoint, OperationJournalCheckpointError,
    OperationJournalCheckpointFreshnessPolicy, OperationJournalConsistencyProof,
    operation_wal_empty_merkle_root,
};

/// Domain/schema label for stateful witness receipts.
pub const STATEFUL_OPERATION_WITNESS_SCHEMA: &str = "xenia-operation-wal-stateful-witness-v1";

/// A signed receipt for one exact checkpoint transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatefulOperationWitnessReceipt {
    /// Authenticated session bound by the host checkpoint.
    pub session_fingerprint: [u8; 32],
    /// Monotonic generation local to this witness and session.
    pub generation: u64,
    /// Fingerprint of the exact predecessor retained by this witness.
    pub previous_checkpoint_fingerprint: Option<[u8; 32]>,
    /// Fingerprint of the exact candidate checkpoint.
    pub checkpoint_fingerprint: [u8; 32],
    /// Pinned witness identity.
    pub witness_public_key: [u8; 32],
    /// Unix seconds when the witness accepted the transition.
    pub timestamp_unix_secs: u64,
    /// Ed25519 signature over every transition field.
    #[serde(with = "serde_big_array::BigArray")]
    pub signature: [u8; 64],
}

impl StatefulOperationWitnessReceipt {
    /// Verify a receipt against the exact host checkpoint, witness key, and
    /// independently expected predecessor fingerprint.
    pub fn verify(
        &self,
        checkpoint: &OperationJournalCheckpoint,
        trusted_host_public_key: &[u8; 32],
        trusted_witness_public_key: &[u8; 32],
        expected_previous_fingerprint: Option<[u8; 32]>,
    ) -> Result<(), StatefulOperationWitnessError> {
        checkpoint.verify(trusted_host_public_key)?;
        if self.generation == 0
            || self.session_fingerprint != checkpoint.session_fingerprint
            || self.witness_public_key != *trusted_witness_public_key
            || self.previous_checkpoint_fingerprint != expected_previous_fingerprint
            || self.timestamp_unix_secs < checkpoint.timestamp_unix_secs
            || self.checkpoint_fingerprint != checkpoint.fingerprint()?
            || self.witness_public_key == checkpoint.host_public_key
        {
            return Err(StatefulOperationWitnessError::ReceiptMismatch);
        }
        let key = VerifyingKey::from_bytes(trusted_witness_public_key)
            .map_err(|_| StatefulOperationWitnessError::BadWitnessPublicKey)?;
        let message = stateful_operation_witness_message(
            &self.session_fingerprint,
            self.generation,
            self.previous_checkpoint_fingerprint.as_ref(),
            &self.checkpoint_fingerprint,
            &self.witness_public_key,
            self.timestamp_unix_secs,
        );
        key.verify(&message, &Signature::from_bytes(&self.signature))
            .map_err(|_| StatefulOperationWitnessError::BadWitnessSignature)
    }
}

/// Canonical, domain-separated bytes signed by a stateful witness.
pub fn stateful_operation_witness_message(
    session_fingerprint: &[u8; 32],
    generation: u64,
    previous_checkpoint_fingerprint: Option<&[u8; 32]>,
    checkpoint_fingerprint: &[u8; 32],
    witness_public_key: &[u8; 32],
    timestamp_unix_secs: u64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(256);
    message.extend_from_slice(b"XENIA-OPERATION-WAL-STATEFUL-WITNESS-V1\0");
    message.extend_from_slice(STATEFUL_OPERATION_WITNESS_SCHEMA.as_bytes());
    message.push(0);
    message.extend_from_slice(session_fingerprint);
    message.extend_from_slice(&generation.to_be_bytes());
    match previous_checkpoint_fingerprint {
        Some(fingerprint) => {
            message.push(1);
            message.extend_from_slice(fingerprint);
        }
        None => message.push(0),
    }
    message.extend_from_slice(checkpoint_fingerprint);
    message.extend_from_slice(witness_public_key);
    message.extend_from_slice(&timestamp_unix_secs.to_be_bytes());
    message
}

/// Complete state that an independent witness must durably retain atomically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOperationWitnessState {
    /// Current witness generation.
    pub generation: u64,
    /// Exact host checkpoint accepted at this generation.
    pub checkpoint: OperationJournalCheckpoint,
    /// Signature emitted for this exact transition.
    pub receipt: StatefulOperationWitnessReceipt,
}

/// Errors returned by the durable per-witness state store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum OperationJournalWitnessStoreError {
    /// Independent witness storage or network is unavailable.
    #[error("independent operation-WAL witness is unavailable")]
    Unavailable,
    /// Another candidate committed after this writer loaded its predecessor.
    #[error("operation-WAL witness compare-and-swap conflict")]
    CompareAndSwapConflict,
    /// The requested update violates the generation or predecessor contract.
    #[error("operation-WAL witness rejected an invalid state transition")]
    InvalidTransition,
    /// Witness storage is internally unavailable or poisoned.
    #[error("operation-WAL witness storage is poisoned")]
    Poisoned,
    /// The database state does not match the independently retained monotonic
    /// generation/fingerprint. This includes restoration of an older snapshot.
    #[error("operation-WAL witness storage rollback detected")]
    RollbackDetected,
}

/// Production storage contract for one independent witness.
///
/// Implementations MUST authenticate callers and perform a durable atomic
/// compare-and-swap over both generation and predecessor fingerprint. A
/// successful result must survive process and machine restart.
///
/// **Durability is not rollback resistance.** The implementation MUST retain
/// an anti-rollback high-water mark outside the restorable database snapshot
/// (for example, an HSM/TPM monotonic counter, a separately administered
/// append-only service, or a remote quorum). On every load and compare-and-swap,
/// it MUST verify that the database generation and checkpoint fingerprint
/// exactly match that protected floor. If a snapshot restore, backup replay, or
/// storage failover presents an older or conflicting state, it MUST return
/// RollbackDetected and MUST NOT issue a new witness signature. Advancing the
/// database and protected floor must be one recoverable protocol: ambiguous
/// advancement fails closed and is resolved by reading the protected floor,
/// never by resetting it to the database snapshot.
///
/// Suitable implementations include a separately administered service backed
/// by such a protected monotonic store. A file colocated with the WAL, a
/// database snapshot alone, or a process-local mutex is not independent.
pub trait OperationJournalWitnessStateStore: Send + Sync {
    /// Load this witness's current retained state for one session.
    fn load(
        &self,
        session_fingerprint: [u8; 32],
    ) -> Result<Option<StoredOperationWitnessState>, OperationJournalWitnessStoreError>;

    /// Atomically store next only when the retained generation and predecessor
    /// fingerprint match the supplied expectations.
    ///
    /// None expectations mean first-use initialization and are restricted by
    /// the service to the empty genesis checkpoint.
    fn compare_and_swap(
        &self,
        session_fingerprint: [u8; 32],
        expected_generation: Option<u64>,
        expected_previous_fingerprint: Option<[u8; 32]>,
        next: StoredOperationWitnessState,
    ) -> Result<StoredOperationWitnessState, OperationJournalWitnessStoreError>;
}

/// A stateful witness signs only successors of the checkpoint retained in its
/// own durable state store.
pub struct StatefulOperationJournalWitness<S> {
    store: S,
    signing_key: SigningKey,
    trusted_host_public_key: [u8; 32],
}

impl<S: OperationJournalWitnessStateStore> StatefulOperationJournalWitness<S> {
    /// Bind a witness signing key to a separately pinned host key and store.
    pub fn new(
        store: S,
        signing_key: SigningKey,
        trusted_host_public_key: [u8; 32],
    ) -> Result<Self, StatefulOperationWitnessError> {
        if signing_key.verifying_key().to_bytes() == trusted_host_public_key {
            return Err(StatefulOperationWitnessError::WitnessKeyEqualsHostKey);
        }
        Ok(Self {
            store,
            signing_key,
            trusted_host_public_key,
        })
    }

    /// The pinned identity of this witness.
    pub fn witness_public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Read the state retained by the independent store. This method does not
    /// promote a local journal or accept a caller-supplied predecessor.
    pub fn retained_state(
        &self,
        session_fingerprint: [u8; 32],
    ) -> Result<Option<StoredOperationWitnessState>, StatefulOperationWitnessError> {
        let state = self.store.load(session_fingerprint)?;
        if let Some(state) = &state {
            self.verify_stored_state(session_fingerprint, state)?;
        }
        Ok(state)
    }

    /// Verify and atomically accept one checkpoint successor.
    ///
    /// The predecessor is read from this witness's own store. A caller cannot
    /// choose or replace it. Retrying an already committed exact candidate is
    /// idempotent; a competing successor cannot acquire this witness's
    /// signature after another successor wins the durable CAS.
    pub fn commit_checkpoint(
        &self,
        candidate: OperationJournalCheckpoint,
        consistency_proof: Option<&OperationJournalConsistencyProof>,
    ) -> Result<StatefulOperationWitnessReceipt, StatefulOperationWitnessError> {
        // The witness, not the WAL host, supplies the receipt timestamp.
        let timestamp_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StatefulOperationWitnessError::ClockUnavailable)?
            .as_secs();
        candidate.verify(&self.trusted_host_public_key)?;
        let session = candidate.session_fingerprint;
        let candidate_fingerprint = candidate.fingerprint()?;
        let current = self.store.load(session)?;

        if let Some(state) = &current {
            self.verify_stored_state(session, state)?;
            if state.checkpoint.fingerprint()? == candidate_fingerprint {
                // A previous durable CAS may have succeeded even if its reply
                // was lost. Return the original receipt, not a new signature.
                return Ok(state.receipt.clone());
            }
        }

        let (expected_generation, previous_fingerprint, generation) = match current.as_ref() {
            None => {
                if candidate.journal_sequence != 0
                    || candidate.wal_chain_digest != [0; 32]
                    || candidate.merkle_root != operation_wal_empty_merkle_root()
                    || candidate.last_operation_sequence.is_some()
                    || !candidate.head_inclusion_proof.is_empty()
                    || consistency_proof.is_some()
                {
                    return Err(StatefulOperationWitnessError::GenesisMustBeEmpty);
                }
                (None, None, 1)
            }
            Some(previous) => {
                let proof = consistency_proof
                    .ok_or(StatefulOperationWitnessError::MissingConsistencyProof)?;
                proof.verify(
                    &previous.checkpoint,
                    &candidate,
                    &self.trusted_host_public_key,
                )?;
                if candidate.journal_sequence < previous.checkpoint.journal_sequence
                    || (candidate.journal_sequence == previous.checkpoint.journal_sequence
                        && candidate.timestamp_unix_secs <= previous.checkpoint.timestamp_unix_secs)
                {
                    return Err(StatefulOperationWitnessError::NonIncreasingCheckpoint);
                }
                if timestamp_unix_secs < previous.receipt.timestamp_unix_secs {
                    return Err(StatefulOperationWitnessError::WitnessTimestampRegressed);
                }
                if timestamp_unix_secs < candidate.timestamp_unix_secs {
                    return Err(StatefulOperationWitnessError::WitnessPredatesCheckpoint);
                }
                let previous_fingerprint = previous.checkpoint.fingerprint()?;
                let generation = previous
                    .generation
                    .checked_add(1)
                    .ok_or(StatefulOperationWitnessError::GenerationExhausted)?;
                (
                    Some(previous.generation),
                    Some(previous_fingerprint),
                    generation,
                )
            }
        };

        let witness_public_key = self.witness_public_key();
        let message = stateful_operation_witness_message(
            &session,
            generation,
            previous_fingerprint.as_ref(),
            &candidate_fingerprint,
            &witness_public_key,
            timestamp_unix_secs,
        );
        let receipt = StatefulOperationWitnessReceipt {
            session_fingerprint: session,
            generation,
            previous_checkpoint_fingerprint: previous_fingerprint,
            checkpoint_fingerprint: candidate_fingerprint,
            witness_public_key,
            timestamp_unix_secs,
            signature: self.signing_key.sign(&message).to_bytes(),
        };
        let next = StoredOperationWitnessState {
            generation,
            checkpoint: candidate,
            receipt: receipt.clone(),
        };

        match self.store.compare_and_swap(
            session,
            expected_generation,
            previous_fingerprint,
            next.clone(),
        ) {
            Ok(stored) => {
                if stored != next {
                    return Err(StatefulOperationWitnessError::StoreReturnedUnexpectedState);
                }
                self.verify_stored_state(session, &stored)?;
                Ok(stored.receipt)
            }
            Err(OperationJournalWitnessStoreError::CompareAndSwapConflict) => {
                // Concurrent retries for the same candidate are idempotent.
                // A different successor is rejected.
                let latest = self
                    .store
                    .load(session)?
                    .ok_or(OperationJournalWitnessStoreError::CompareAndSwapConflict)?;
                self.verify_stored_state(session, &latest)?;
                if latest.checkpoint.fingerprint()? == candidate_fingerprint
                    && latest.receipt.previous_checkpoint_fingerprint == previous_fingerprint
                {
                    Ok(latest.receipt)
                } else {
                    Err(OperationJournalWitnessStoreError::CompareAndSwapConflict.into())
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    fn verify_stored_state(
        &self,
        session_fingerprint: [u8; 32],
        state: &StoredOperationWitnessState,
    ) -> Result<(), StatefulOperationWitnessError> {
        if state.generation == 0
            || state.generation != state.receipt.generation
            || state.checkpoint.session_fingerprint != session_fingerprint
        {
            return Err(StatefulOperationWitnessError::CorruptStoredState);
        }
        state.checkpoint.verify(&self.trusted_host_public_key)?;
        state.receipt.verify(
            &state.checkpoint,
            &self.trusted_host_public_key,
            &self.witness_public_key(),
            state.receipt.previous_checkpoint_fingerprint,
        )?;
        Ok(())
    }
}

/// Byzantine quorum policy for a known committee and maximum faulty-member
/// budget. Two accepted quorums must intersect in more identities than the
/// maximum number of Byzantine witnesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationJournalWitnessQuorumPolicy {
    /// Number of independently administered witness identities.
    pub committee_size: usize,
    /// Maximum Byzantine witnesses tolerated by the policy.
    pub maximum_byzantine: usize,
    /// Required distinct stateful witness receipts.
    pub quorum_size: usize,
}

impl OperationJournalWitnessQuorumPolicy {
    /// Construct only a policy with n >= 3f + 1 and 2q - n > f.
    pub fn new(
        committee_size: usize,
        maximum_byzantine: usize,
        quorum_size: usize,
    ) -> Result<Self, StatefulOperationWitnessError> {
        let minimum_committee = maximum_byzantine
            .checked_mul(3)
            .and_then(|value| value.checked_add(1))
            .ok_or(StatefulOperationWitnessError::InvalidQuorumPolicy)?;
        let twice_quorum = quorum_size
            .checked_mul(2)
            .ok_or(StatefulOperationWitnessError::InvalidQuorumPolicy)?;
        let required_intersection = committee_size
            .checked_add(maximum_byzantine)
            .ok_or(StatefulOperationWitnessError::InvalidQuorumPolicy)?;
        if committee_size == 0
            || committee_size < minimum_committee
            || quorum_size == 0
            || quorum_size > committee_size
            || twice_quorum <= required_intersection
        {
            return Err(StatefulOperationWitnessError::InvalidQuorumPolicy);
        }
        Ok(Self {
            committee_size,
            maximum_byzantine,
            quorum_size,
        })
    }

    /// Minimum number of honest witnesses in the intersection of any two
    /// quorums under the configured Byzantine bound.
    pub fn minimum_honest_intersection(self) -> usize {
        self.quorum_size * 2 - self.committee_size - self.maximum_byzantine
    }
}

/// A verified portable quorum for one exact checkpoint transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOperationJournalWitnessQuorum {
    /// Exact checkpoint independently witnessed.
    pub checkpoint: OperationJournalCheckpoint,
    /// Fingerprint of the predecessor extended by the witness quorum.
    pub previous_checkpoint_fingerprint: Option<[u8; 32]>,
    /// Verified unique witness identities.
    pub witness_public_keys: Vec<[u8; 32]>,
    /// Guaranteed honest intersection between any two accepted quorums.
    pub minimum_honest_intersection: usize,
}

/// Verify stateful witness receipts for one exact checkpoint transition.
pub fn verify_operation_journal_witness_quorum(
    previous: Option<&OperationJournalCheckpoint>,
    candidate: &OperationJournalCheckpoint,
    consistency_proof: Option<&OperationJournalConsistencyProof>,
    trusted_host_public_key: &[u8; 32],
    trusted_witness_public_keys: &[[u8; 32]],
    policy: OperationJournalWitnessQuorumPolicy,
    receipts: &[StatefulOperationWitnessReceipt],
) -> Result<VerifiedOperationJournalWitnessQuorum, StatefulOperationWitnessError> {
    OperationJournalWitnessQuorumPolicy::new(
        policy.committee_size,
        policy.maximum_byzantine,
        policy.quorum_size,
    )?;
    if trusted_witness_public_keys.len() != policy.committee_size {
        return Err(StatefulOperationWitnessError::TrustedCommitteeSizeMismatch);
    }
    let trusted = trusted_witness_public_keys
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    if trusted.len() != policy.committee_size {
        return Err(StatefulOperationWitnessError::DuplicateTrustedWitnessKey);
    }
    candidate.verify(trusted_host_public_key)?;
    let previous_fingerprint = match (previous, consistency_proof) {
        (None, None)
            if candidate.journal_sequence == 0
                && candidate.wal_chain_digest == [0; 32]
                && candidate.merkle_root == operation_wal_empty_merkle_root() =>
        {
            None
        }
        (Some(previous), Some(proof)) => {
            proof.verify(previous, candidate, trusted_host_public_key)?;
            Some(previous.fingerprint()?)
        }
        _ => return Err(StatefulOperationWitnessError::InvalidCheckpointTransition),
    };

    let mut seen = BTreeSet::new();
    for receipt in receipts {
        if !trusted.contains(&receipt.witness_public_key) {
            return Err(StatefulOperationWitnessError::UntrustedWitness);
        }
        if !seen.insert(receipt.witness_public_key) {
            return Err(StatefulOperationWitnessError::DuplicateWitnessReceipt);
        }
        receipt.verify(
            candidate,
            trusted_host_public_key,
            &receipt.witness_public_key,
            previous_fingerprint,
        )?;
    }
    if seen.len() < policy.quorum_size {
        return Err(StatefulOperationWitnessError::QuorumNotMet {
            verified: seen.len(),
            required: policy.quorum_size,
        });
    }
    Ok(VerifiedOperationJournalWitnessQuorum {
        checkpoint: candidate.clone(),
        previous_checkpoint_fingerprint: previous_fingerprint,
        witness_public_keys: seen.into_iter().collect(),
        minimum_honest_intersection: policy.minimum_honest_intersection(),
    })
}

/// Verify a quorum while enforcing checkpoint and witness-receipt freshness.
/// Signature validity alone does not prevent replay of a stale view.
pub fn verify_operation_journal_witness_quorum_with_freshness(
    previous: Option<&OperationJournalCheckpoint>,
    candidate: &OperationJournalCheckpoint,
    consistency_proof: Option<&OperationJournalConsistencyProof>,
    trusted_host_public_key: &[u8; 32],
    trusted_witness_public_keys: &[[u8; 32]],
    policy: OperationJournalWitnessQuorumPolicy,
    receipts: &[StatefulOperationWitnessReceipt],
    now_unix_secs: u64,
    freshness: OperationJournalCheckpointFreshnessPolicy,
) -> Result<VerifiedOperationJournalWitnessQuorum, StatefulOperationWitnessError> {
    let verified = verify_operation_journal_witness_quorum(
        previous,
        candidate,
        consistency_proof,
        trusted_host_public_key,
        trusted_witness_public_keys,
        policy,
        receipts,
    )?;
    candidate.verify_freshness(trusted_host_public_key, now_unix_secs, freshness)?;
    let maximum_timestamp = now_unix_secs.saturating_add(freshness.max_future_skew_secs);
    for receipt in receipts {
        if receipt.timestamp_unix_secs > maximum_timestamp {
            return Err(StatefulOperationWitnessError::WitnessTimestampFromFuture);
        }
    }
    Ok(verified)
}

/// Errors from stateful witness advancement and quorum verification.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum StatefulOperationWitnessError {
    /// A host checkpoint or Merkle proof failed verification.
    #[error("operation checkpoint verification failed: {0}")]
    Checkpoint(#[from] OperationJournalCheckpointError),
    /// The persistent witness store failed.
    #[error("operation witness store failed: {0}")]
    Store(#[from] OperationJournalWitnessStoreError),
    /// Witness key must differ from the host checkpoint key.
    #[error("witness key must be distinct from the host checkpoint key")]
    WitnessKeyEqualsHostKey,
    /// Only signed empty genesis may initialize a new witness.
    #[error("first-use witness initialization requires an empty genesis checkpoint")]
    GenesisMustBeEmpty,
    /// Successor checkpoint lacks a Merkle consistency proof.
    #[error("checkpoint successor is missing its Merkle consistency proof")]
    MissingConsistencyProof,
    /// A witness cannot accept a same-height or regressing checkpoint.
    #[error("witness checkpoint sequence must strictly increase")]
    NonIncreasingCheckpoint,
    /// The witness process could not obtain a trusted local wall-clock time.
    #[error("witness clock is unavailable")]
    ClockUnavailable,
    /// A witness receipt is too far in the future.
    #[error("witness receipt timestamp exceeds the permitted future skew")]
    WitnessTimestampFromFuture,
    /// Witness signing time regressed relative to its prior receipt.
    #[error("witness timestamp regressed")]
    WitnessTimestampRegressed,
    /// Witness receipt predates the host checkpoint.
    #[error("witness timestamp predates host checkpoint")]
    WitnessPredatesCheckpoint,
    /// Witness generation counter is exhausted.
    #[error("witness generation counter is exhausted")]
    GenerationExhausted,
    /// Durable store returned different state than requested.
    #[error("witness store returned an unexpected state after compare-and-swap")]
    StoreReturnedUnexpectedState,
    /// Retained witness state failed integrity checks.
    #[error("retained witness state is malformed or inconsistent")]
    CorruptStoredState,
    /// Quorum policy cannot guarantee the stated Byzantine intersection.
    #[error("invalid Byzantine witness quorum policy")]
    InvalidQuorumPolicy,
    /// Number of pinned keys differs from configured committee size.
    #[error("trusted witness-key count does not match committee size")]
    TrustedCommitteeSizeMismatch,
    /// Pinned committee contains duplicate keys.
    #[error("trusted witness committee contains duplicate keys")]
    DuplicateTrustedWitnessKey,
    /// Receipt came from a witness outside the pinned committee.
    #[error("receipt was signed by an untrusted witness")]
    UntrustedWitness,
    /// Same witness appears more than once in a quorum.
    #[error("duplicate witness receipt")]
    DuplicateWitnessReceipt,
    /// Fewer receipts than the required quorum were supplied.
    #[error("witness quorum not met: verified {verified}, required {required}")]
    QuorumNotMet {
        /// Distinct verified witness receipts.
        verified: usize,
        /// Required quorum size.
        required: usize,
    },
    /// Checkpoint, predecessor, and proof do not form an allowed transition.
    #[error("invalid operation-WAL checkpoint transition")]
    InvalidCheckpointTransition,
    /// Signed receipt does not bind the supplied transition.
    #[error("stateful witness receipt does not match the signed transition")]
    ReceiptMismatch,
    /// Witness public key cannot be parsed.
    #[error("invalid witness public key")]
    BadWitnessPublicKey,
    /// Witness signature is invalid.
    #[error("stateful witness signature is invalid")]
    BadWitnessSignature,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation_evidence_checkpoint::{
        OPERATION_WAL_CHECKPOINT_SCHEMA, operation_journal_checkpoint_message,
        operation_wal_empty_merkle_root, operation_wal_merkle_root,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MemoryWitnessStore {
        state: Arc<Mutex<HashMap<[u8; 32], StoredOperationWitnessState>>>,
    }

    impl OperationJournalWitnessStateStore for MemoryWitnessStore {
        fn load(
            &self,
            session_fingerprint: [u8; 32],
        ) -> Result<Option<StoredOperationWitnessState>, OperationJournalWitnessStoreError>
        {
            self.state
                .lock()
                .map(|state| state.get(&session_fingerprint).cloned())
                .map_err(|_| OperationJournalWitnessStoreError::Poisoned)
        }

        fn compare_and_swap(
            &self,
            session_fingerprint: [u8; 32],
            expected_generation: Option<u64>,
            expected_previous_fingerprint: Option<[u8; 32]>,
            next: StoredOperationWitnessState,
        ) -> Result<StoredOperationWitnessState, OperationJournalWitnessStoreError> {
            if next.checkpoint.session_fingerprint != session_fingerprint
                || next.generation != next.receipt.generation
            {
                return Err(OperationJournalWitnessStoreError::InvalidTransition);
            }
            let mut state = self
                .state
                .lock()
                .map_err(|_| OperationJournalWitnessStoreError::Poisoned)?;
            let current = state.get(&session_fingerprint);
            match (expected_generation, current) {
                (None, None)
                    if expected_previous_fingerprint.is_none()
                        && next.generation == 1
                        && next.receipt.previous_checkpoint_fingerprint.is_none()
                        && next.checkpoint.journal_sequence == 0 => {}
                (Some(expected), Some(current))
                    if expected == current.generation
                        && expected_previous_fingerprint
                            == current.checkpoint.fingerprint().ok()
                        && next.generation == expected.saturating_add(1)
                        && next.receipt.previous_checkpoint_fingerprint
                            == expected_previous_fingerprint => {}
                _ => return Err(OperationJournalWitnessStoreError::CompareAndSwapConflict),
            }
            state.insert(session_fingerprint, next.clone());
            Ok(next)
        }
    }

    #[derive(Clone, Default)]
    struct RollbackResistantMemoryWitnessStore {
        inner: Arc<Mutex<RollbackResistantMemoryState>>,
    }

    #[derive(Clone, Default)]
    struct RollbackResistantMemoryState {
        database: HashMap<[u8; 32], StoredOperationWitnessState>,
        // Test analogue of an HSM/remote monotonic floor. The simulated
        // database snapshot intentionally excludes this map.
        protected_floor: HashMap<[u8; 32], (u64, [u8; 32])>,
    }

    impl RollbackResistantMemoryWitnessStore {
        fn database_snapshot(
            &self,
        ) -> Result<HashMap<[u8; 32], StoredOperationWitnessState>, OperationJournalWitnessStoreError> {
            self.inner
                .lock()
                .map(|state| state.database.clone())
                .map_err(|_| OperationJournalWitnessStoreError::Poisoned)
        }

        fn restore_database_snapshot(
            &self,
            snapshot: HashMap<[u8; 32], StoredOperationWitnessState>,
        ) -> Result<(), OperationJournalWitnessStoreError> {
            self.inner
                .lock()
                .map(|mut state| state.database = snapshot)
                .map_err(|_| OperationJournalWitnessStoreError::Poisoned)
        }

        fn load_checked(
            state: &RollbackResistantMemoryState,
            session_fingerprint: [u8; 32],
        ) -> Result<Option<StoredOperationWitnessState>, OperationJournalWitnessStoreError> {
            let stored = state.database.get(&session_fingerprint);
            let floor = state.protected_floor.get(&session_fingerprint);
            match (stored, floor) {
                (None, None) => Ok(None),
                (Some(stored), Some((generation, checkpoint_fingerprint)))
                    if stored.generation == *generation
                        && stored.receipt.checkpoint_fingerprint == *checkpoint_fingerprint =>
                {
                    Ok(Some(stored.clone()))
                }
                // Missing, older, newer, or conflicting database state is
                // not silently repaired from a backup. The protected floor
                // remains authoritative and requires explicit recovery.
                _ => Err(OperationJournalWitnessStoreError::RollbackDetected),
            }
        }
    }

    impl OperationJournalWitnessStateStore for RollbackResistantMemoryWitnessStore {
        fn load(
            &self,
            session_fingerprint: [u8; 32],
        ) -> Result<Option<StoredOperationWitnessState>, OperationJournalWitnessStoreError> {
            let state = self
                .inner
                .lock()
                .map_err(|_| OperationJournalWitnessStoreError::Poisoned)?;
            Self::load_checked(&state, session_fingerprint)
        }

        fn compare_and_swap(
            &self,
            session_fingerprint: [u8; 32],
            expected_generation: Option<u64>,
            expected_previous_fingerprint: Option<[u8; 32]>,
            next: StoredOperationWitnessState,
        ) -> Result<StoredOperationWitnessState, OperationJournalWitnessStoreError> {
            if next.checkpoint.session_fingerprint != session_fingerprint
                || next.generation != next.receipt.generation
            {
                return Err(OperationJournalWitnessStoreError::InvalidTransition);
            }
            let mut state = self
                .inner
                .lock()
                .map_err(|_| OperationJournalWitnessStoreError::Poisoned)?;
            let current = Self::load_checked(&state, session_fingerprint)?;
            match (expected_generation, current.as_ref()) {
                (None, None)
                    if expected_previous_fingerprint.is_none()
                        && next.generation == 1
                        && next.receipt.previous_checkpoint_fingerprint.is_none()
                        && next.checkpoint.journal_sequence == 0 => {}
                (Some(expected), Some(current))
                    if expected == current.generation
                        && expected_previous_fingerprint
                            == current.checkpoint.fingerprint().ok()
                        && next.generation == expected.saturating_add(1)
                        && next.receipt.previous_checkpoint_fingerprint
                            == expected_previous_fingerprint => {}
                _ => return Err(OperationJournalWitnessStoreError::CompareAndSwapConflict),
            }

            // The state and protected floor move together in this model. A
            // production backend must provide equivalent crash atomicity
            // across its database and HSM/remote monotonic primitive.
            state.database.insert(session_fingerprint, next.clone());
            state.protected_floor.insert(
                session_fingerprint,
                (next.generation, next.receipt.checkpoint_fingerprint),
            );
            Ok(next)
        }
    }

    fn make_checkpoint(
        records: &[[u8; 32]],
        session: [u8; 32],
        clock_domain: u64,
        host: &SigningKey,
        timestamp: u64,
        last_operation_sequence: Option<u64>,
    ) -> OperationJournalCheckpoint {
        let journal_sequence = records.len() as u64;
        let wal_chain_digest = records.last().copied().unwrap_or([0; 32]);
        let merkle_root = operation_wal_merkle_root(records);
        let host_public_key = host.verifying_key().to_bytes();
        let message = operation_journal_checkpoint_message(
            &session,
            clock_domain,
            journal_sequence,
            &wal_chain_digest,
            &merkle_root,
            last_operation_sequence,
            &host_public_key,
            timestamp,
        );
        OperationJournalCheckpoint {
            schema: OPERATION_WAL_CHECKPOINT_SCHEMA.to_owned(),
            session_fingerprint: session,
            clock_domain,
            journal_sequence,
            wal_chain_digest,
            merkle_root,
            last_operation_sequence,
            head_inclusion_proof: Vec::new(),
            host_public_key,
            timestamp_unix_secs: timestamp,
            signature: host.sign(&message).to_bytes(),
        }
    }

    fn witness(
        store: MemoryWitnessStore,
        host: &SigningKey,
        signer: &SigningKey,
    ) -> StatefulOperationJournalWitness<MemoryWitnessStore> {
        StatefulOperationJournalWitness::new(
            store,
            (*signer).clone(),
            host.verifying_key().to_bytes(),
        )
        .unwrap_or_else(|error| panic!("witness construction failed: {error:?}"))
    }

    fn genesis(host: &SigningKey) -> OperationJournalCheckpoint {
        let checkpoint = make_checkpoint(&[], [7; 32], 9, host, 100, None);
        assert_eq!(checkpoint.merkle_root, operation_wal_empty_merkle_root());
        checkpoint
    }

    fn successor(
        host: &SigningKey,
        previous: &OperationJournalCheckpoint,
        record: [u8; 32],
        timestamp: u64,
    ) -> (OperationJournalCheckpoint, OperationJournalConsistencyProof) {
        let records = [record];
        let candidate = make_checkpoint(&records, [7; 32], 9, host, timestamp, Some(1));
        let proof = OperationJournalConsistencyProof::create(
            previous,
            &candidate,
            &records,
            &host.verifying_key().to_bytes(),
        )
        .unwrap_or_else(|error| panic!("proof construction failed: {error:?}"));
        (candidate, proof)
    }


    #[test]
    fn restoring_an_older_database_snapshot_cannot_roll_back_the_witness() {
        let host = SigningKey::from_bytes(&[51; 32]);
        let signer = SigningKey::from_bytes(&[52; 32]);
        let store = RollbackResistantMemoryWitnessStore::default();
        let witness = StatefulOperationJournalWitness::new(
            store.clone(),
            signer,
            host.verifying_key().to_bytes(),
        )
        .unwrap_or_else(|error| panic!("witness construction failed: {error:?}"));

        let genesis = genesis(&host);
        witness
            .commit_checkpoint(genesis.clone(), None)
            .unwrap_or_else(|error| panic!("genesis commit failed: {error:?}"));
        let old_database_snapshot = store
            .database_snapshot()
            .unwrap_or_else(|error| panic!("database snapshot failed: {error:?}"));

        let (checkpoint_a, proof_a) = successor(&host, &genesis, [71; 32], 110);
        witness
            .commit_checkpoint(checkpoint_a, Some(&proof_a))
            .unwrap_or_else(|error| panic!("successor commit failed: {error:?}"));

        // Simulate restoration of the database volume from its old snapshot.
        // The independent monotonic floor is deliberately not restored.
        store
            .restore_database_snapshot(old_database_snapshot)
            .unwrap_or_else(|error| panic!("database restore failed: {error:?}"));

        assert_eq!(
            witness.retained_state([7; 32]),
            Err(StatefulOperationWitnessError::Store(
                OperationJournalWitnessStoreError::RollbackDetected
            ))
        );

        let (conflicting_checkpoint, conflicting_proof) =
            successor(&host, &genesis, [72; 32], 111);
        assert_eq!(
            witness.commit_checkpoint(
                conflicting_checkpoint,
                Some(&conflicting_proof)
            ),
            Err(StatefulOperationWitnessError::Store(
                OperationJournalWitnessStoreError::RollbackDetected
            ))
        );
    }

    #[test]
    fn first_use_accepts_only_signed_empty_genesis_and_is_idempotent() {
        let host = SigningKey::from_bytes(&[1; 32]);
        let signer = SigningKey::from_bytes(&[2; 32]);
        let store = MemoryWitnessStore::default();
        let witness = witness(store, &host, &signer);
        let genesis = genesis(&host);
        let first = witness
            .commit_checkpoint(genesis.clone(), None)
            .unwrap_or_else(|error| panic!("genesis commit failed: {error:?}"));
        let retry = witness
            .commit_checkpoint(genesis, None)
            .unwrap_or_else(|error| panic!("idempotent retry failed: {error:?}"));
        assert_eq!(first, retry);
        assert_eq!(first.generation, 1);
        assert!(first.previous_checkpoint_fingerprint.is_none());
    }

    #[test]
    fn one_witness_cannot_sign_two_successors_of_the_same_predecessor() {
        let host = SigningKey::from_bytes(&[3; 32]);
        let signer = SigningKey::from_bytes(&[4; 32]);
        let store = MemoryWitnessStore::default();
        let witness = witness(store, &host, &signer);
        let previous = genesis(&host);
        witness
            .commit_checkpoint(previous.clone(), None)
            .unwrap_or_else(|error| panic!("genesis commit failed: {error:?}"));
        let (candidate_a, proof_a) = successor(&host, &previous, [31; 32], 110);
        let (candidate_b, proof_b) = successor(&host, &previous, [32; 32], 111);
        witness
            .commit_checkpoint(candidate_a.clone(), Some(&proof_a))
            .unwrap_or_else(|error| panic!("first successor failed: {error:?}"));
        assert!(
            witness
                .commit_checkpoint(candidate_b, Some(&proof_b))
                .is_err()
        );
        assert_eq!(
            witness
                .retained_state([7; 32])
                .unwrap_or_else(|error| panic!("state read failed: {error:?}"))
                .unwrap_or_else(|| panic!("retained state missing"))
                .checkpoint,
            candidate_a
        );
    }

    #[test]
    fn concurrent_competing_successors_have_exactly_one_witness_winner() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let host = SigningKey::from_bytes(&[5; 32]);
        let signer = SigningKey::from_bytes(&[6; 32]);
        let store = MemoryWitnessStore::default();
        let previous = genesis(&host);
        let (candidate_a, proof_a) = successor(&host, &previous, [41; 32], 110);
        let (candidate_b, proof_b) = successor(&host, &previous, [42; 32], 111);

        let initializer = witness(store.clone(), &host, &signer);
        initializer
            .commit_checkpoint(previous, None)
            .unwrap_or_else(|error| panic!("genesis commit failed: {error:?}"));

        let witness_a = witness(store.clone(), &host, &signer);
        let witness_b = witness(store.clone(), &host, &signer);
        let barrier = Arc::new(Barrier::new(3));

        let barrier_a = Arc::clone(&barrier);
        let thread_a = thread::spawn(move || {
            barrier_a.wait();
            witness_a.commit_checkpoint(candidate_a, Some(&proof_a))
        });
        let barrier_b = Arc::clone(&barrier);
        let thread_b = thread::spawn(move || {
            barrier_b.wait();
            witness_b.commit_checkpoint(candidate_b, Some(&proof_b))
        });

        barrier.wait();
        let result_a = thread_a
            .join()
            .unwrap_or_else(|_| panic!("candidate A thread panicked"));
        let result_b = thread_b
            .join()
            .unwrap_or_else(|_| panic!("candidate B thread panicked"));
        assert_ne!(result_a.is_ok(), result_b.is_ok());

        let retained = initializer
            .retained_state([7; 32])
            .unwrap_or_else(|error| panic!("retained state read failed: {error:?}"))
            .unwrap_or_else(|| panic!("witness state disappeared"));
        assert_eq!(retained.generation, 2);
        assert!(
            retained.checkpoint.wal_chain_digest == [41; 32]
                || retained.checkpoint.wal_chain_digest == [42; 32]
        );
    }

    #[test]
    fn same_wal_head_can_be_renewed_at_a_later_timestamp() {
        let host = SigningKey::from_bytes(&[15; 32]);
        let signer = SigningKey::from_bytes(&[16; 32]);
        let witness = witness(MemoryWitnessStore::default(), &host, &signer);
        let empty = genesis(&host);
        witness
            .commit_checkpoint(empty.clone(), None)
            .unwrap_or_else(|error| panic!("genesis commit failed: {error:?}"));

        let records = [[91; 32]];
        let first = make_checkpoint(&records, [7; 32], 9, &host, 110, Some(1));
        let first_proof = OperationJournalConsistencyProof::create(
            &empty,
            &first,
            &records,
            &host.verifying_key().to_bytes(),
        )
        .unwrap_or_else(|error| panic!("first proof failed: {error:?}"));
        let first_receipt = witness
            .commit_checkpoint(first.clone(), Some(&first_proof))
            .unwrap_or_else(|error| panic!("first checkpoint failed: {error:?}"));
        assert_eq!(first_receipt.generation, 2);

        let renewed = make_checkpoint(&records, [7; 32], 9, &host, 120, Some(1));
        let renewal_proof = OperationJournalConsistencyProof::create(
            &first,
            &renewed,
            &records,
            &host.verifying_key().to_bytes(),
        )
        .unwrap_or_else(|error| panic!("renewal proof failed: {error:?}"));
        let renewal_receipt = witness
            .commit_checkpoint(renewed.clone(), Some(&renewal_proof))
            .unwrap_or_else(|error| panic!("same-head renewal failed: {error:?}"));
        assert_eq!(renewal_receipt.generation, 3);
        assert_eq!(renewed.journal_sequence, first.journal_sequence);
        assert_eq!(renewed.wal_chain_digest, first.wal_chain_digest);
        assert_eq!(renewed.merkle_root, first.merkle_root);
        assert!(renewal_receipt.timestamp_unix_secs >= first_receipt.timestamp_unix_secs);
    }

    #[test]
    fn quorum_policy_requires_an_honest_intersection() {
        let safe = OperationJournalWitnessQuorumPolicy::new(4, 1, 3)
            .unwrap_or_else(|error| panic!("safe policy rejected: {error:?}"));
        assert_eq!(safe.minimum_honest_intersection(), 1);
        assert_eq!(
            OperationJournalWitnessQuorumPolicy::new(4, 1, 2),
            Err(StatefulOperationWitnessError::InvalidQuorumPolicy)
        );
        assert_eq!(
            OperationJournalWitnessQuorumPolicy::new(3, 1, 3),
            Err(StatefulOperationWitnessError::InvalidQuorumPolicy)
        );
    }

    #[test]
    fn stateful_receipts_verify_as_one_exact_quorum_transition() {
        let host = SigningKey::from_bytes(&[7; 32]);
        let witness_keys = (20_u8..24)
            .map(|seed| SigningKey::from_bytes(&[seed; 32]))
            .collect::<Vec<_>>();
        let previous = genesis(&host);
        let (candidate, proof) = successor(&host, &previous, [51; 32], 110);
        let mut next_receipts = Vec::new();
        for key in &witness_keys {
            let store = MemoryWitnessStore::default();
            let witness = witness(store, &host, key);
            witness
                .commit_checkpoint(previous.clone(), None)
                .unwrap_or_else(|error| panic!("genesis witness failed: {error:?}"));
            next_receipts.push(
                witness
                    .commit_checkpoint(candidate.clone(), Some(&proof))
                    .unwrap_or_else(|error| panic!("successor witness failed: {error:?}")),
            );
        }
        let trusted = witness_keys
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect::<Vec<_>>();
        let policy = OperationJournalWitnessQuorumPolicy::new(4, 1, 3)
            .unwrap_or_else(|error| panic!("policy invalid: {error:?}"));
        let verified = verify_operation_journal_witness_quorum(
            Some(&previous),
            &candidate,
            Some(&proof),
            &host.verifying_key().to_bytes(),
            &trusted,
            policy,
            &next_receipts[..3],
        )
        .unwrap_or_else(|error| panic!("quorum verification failed: {error:?}"));
        assert_eq!(verified.witness_public_keys.len(), 3);
        assert_eq!(verified.minimum_honest_intersection, 1);
        assert_eq!(
            verify_operation_journal_witness_quorum(
                Some(&previous),
                &candidate,
                Some(&proof),
                &host.verifying_key().to_bytes(),
                &trusted,
                policy,
                &next_receipts[..2],
            ),
            Err(StatefulOperationWitnessError::QuorumNotMet {
                verified: 2,
                required: 3,
            })
        );
    }

    #[test]
    fn one_byzantine_double_signer_cannot_create_two_three_of_four_quorums() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let host = SigningKey::from_bytes(&[70; 32]);
        let byzantine = SigningKey::from_bytes(&[71; 32]);
        let honest_a = SigningKey::from_bytes(&[72; 32]);
        let honest_b = SigningKey::from_bytes(&[73; 32]);
        let honest_c = SigningKey::from_bytes(&[74; 32]);
        let keys = [&byzantine, &honest_a, &honest_b, &honest_c];
        let trusted = keys
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect::<Vec<_>>();
        let previous = genesis(&host);
        let (candidate_a, proof_a) = successor(&host, &previous, [81; 32], 110);
        let (candidate_b, proof_b) = successor(&host, &previous, [82; 32], 111);

        let commit_honest = |signer: &SigningKey,
                             candidate: &OperationJournalCheckpoint,
                             proof: &OperationJournalConsistencyProof| {
            let witness = witness(MemoryWitnessStore::default(), &host, signer);
            witness
                .commit_checkpoint(previous.clone(), None)
                .unwrap_or_else(|error| panic!("genesis commit failed: {error:?}"));
            witness
                .commit_checkpoint(candidate.clone(), Some(proof))
                .unwrap_or_else(|error| panic!("honest successor commit failed: {error:?}"))
        };
        let honest_a_receipt = commit_honest(&honest_a, &candidate_a, &proof_a);
        let honest_b_receipt = commit_honest(&honest_b, &candidate_a, &proof_a);
        let honest_c_receipt = commit_honest(&honest_c, &candidate_b, &proof_b);

        let make_byzantine_receipt = |candidate: &OperationJournalCheckpoint,
                                      previous: &OperationJournalCheckpoint,
                                      signer: &SigningKey| {
            let session = candidate.session_fingerprint;
            let generation = 2;
            let previous_fingerprint = Some(
                previous
                    .fingerprint()
                    .unwrap_or_else(|error| panic!("previous fingerprint failed: {error:?}")),
            );
            let checkpoint_fingerprint = candidate
                .fingerprint()
                .unwrap_or_else(|error| panic!("candidate fingerprint failed: {error:?}"));
            let witness_public_key = signer.verifying_key().to_bytes();
            let timestamp_unix_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_else(|error| panic!("system clock failed: {error:?}"))
                .as_secs();
            let message = stateful_operation_witness_message(
                &session,
                generation,
                previous_fingerprint.as_ref(),
                &checkpoint_fingerprint,
                &witness_public_key,
                timestamp_unix_secs,
            );
            StatefulOperationWitnessReceipt {
                session_fingerprint: session,
                generation,
                previous_checkpoint_fingerprint: previous_fingerprint,
                checkpoint_fingerprint,
                witness_public_key,
                timestamp_unix_secs,
                signature: signer.sign(&message).to_bytes(),
            }
        };
        let byzantine_a = make_byzantine_receipt(&candidate_a, &previous, &byzantine);
        let byzantine_b = make_byzantine_receipt(&candidate_b, &previous, &byzantine);
        let policy = OperationJournalWitnessQuorumPolicy::new(4, 1, 3)
            .unwrap_or_else(|error| panic!("quorum policy invalid: {error:?}"));
        let host_public_key = host.verifying_key().to_bytes();

        let quorum_a = [byzantine_a.clone(), honest_a_receipt, honest_b_receipt];
        assert!(
            verify_operation_journal_witness_quorum(
                Some(&previous),
                &candidate_a,
                Some(&proof_a),
                &host_public_key,
                &trusted,
                policy,
                &quorum_a,
            )
            .is_ok()
        );

        // The only identity willing to sign both forks is Byzantine. The
        // honest witness that saw A refuses B; the third honest witness saw
        // B but cannot complete a quorum without another honest intersection.
        let quorum_b = [byzantine_b, honest_c_receipt];
        assert_eq!(
            verify_operation_journal_witness_quorum(
                Some(&previous),
                &candidate_b,
                Some(&proof_b),
                &host_public_key,
                &trusted,
                policy,
                &quorum_b,
            ),
            Err(StatefulOperationWitnessError::QuorumNotMet {
                verified: 2,
                required: 3,
            })
        );
    }

    #[test]
    fn future_witness_receipts_are_rejected_even_with_valid_signatures() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let host = SigningKey::from_bytes(&[90; 32]);
        let witness_key = SigningKey::from_bytes(&[91; 32]);
        let checkpoint = genesis(&host);
        let session = checkpoint.session_fingerprint;
        let generation = 1;
        let checkpoint_fingerprint = checkpoint
            .fingerprint()
            .unwrap_or_else(|error| panic!("checkpoint fingerprint failed: {error:?}"));
        let witness_public_key = witness_key.verifying_key().to_bytes();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_else(|error| panic!("system clock failed: {error:?}"))
            .as_secs();
        let timestamp_unix_secs = now.saturating_add(3_600);
        let message = stateful_operation_witness_message(
            &session,
            generation,
            None,
            &checkpoint_fingerprint,
            &witness_public_key,
            timestamp_unix_secs,
        );
        let receipt = StatefulOperationWitnessReceipt {
            session_fingerprint: session,
            generation,
            previous_checkpoint_fingerprint: None,
            checkpoint_fingerprint,
            witness_public_key,
            timestamp_unix_secs,
            signature: witness_key.sign(&message).to_bytes(),
        };
        let trusted_host = host.verifying_key().to_bytes();
        let trusted_witnesses = [witness_public_key];
        let policy = OperationJournalWitnessQuorumPolicy::new(1, 0, 1)
            .unwrap_or_else(|error| panic!("quorum policy invalid: {error:?}"));
        assert_eq!(
            verify_operation_journal_witness_quorum_with_freshness(
                None,
                &checkpoint,
                None,
                &trusted_host,
                &trusted_witnesses,
                policy,
                &[receipt],
                now,
                OperationJournalCheckpointFreshnessPolicy {
                    max_age_secs: None,
                    max_future_skew_secs: 300,
                },
            ),
            Err(StatefulOperationWitnessError::WitnessTimestampFromFuture)
        );
    }

    #[test]
    fn forged_receipt_and_wrong_predecessor_are_rejected() {
        let host = SigningKey::from_bytes(&[8; 32]);
        let signer = SigningKey::from_bytes(&[9; 32]);
        let witness = witness(MemoryWitnessStore::default(), &host, &signer);
        let previous = genesis(&host);
        witness
            .commit_checkpoint(previous.clone(), None)
            .unwrap_or_else(|error| panic!("genesis commit failed: {error:?}"));
        let (candidate, proof) = successor(&host, &previous, [61; 32], 110);
        let mut receipt = witness
            .commit_checkpoint(candidate.clone(), Some(&proof))
            .unwrap_or_else(|error| panic!("successor failed: {error:?}"));
        let trusted_host = host.verifying_key().to_bytes();
        let trusted_witness = signer.verifying_key().to_bytes();
        assert!(
            receipt
                .verify(&candidate, &trusted_host, &trusted_witness, None)
                .is_err()
        );
        receipt.generation = receipt.generation.saturating_add(1);
        assert!(
            receipt
                .verify(
                    &candidate,
                    &trusted_host,
                    &trusted_witness,
                    Some(previous.fingerprint().unwrap_or([0; 32])),
                )
                .is_err()
        );
    }
}
