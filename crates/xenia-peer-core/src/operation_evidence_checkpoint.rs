// Copyright (c) 2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Independently witnessed checkpoints for the durable operation-evidence WAL.
//!
//! The WAL's ordinary hash chain detects modifications inside the retained
//! file. It cannot detect replacement with an older, internally valid file
//! unless a checkpoint has been retained outside the WAL host's trust domain.
//! This module adds:
//!
//! - host-signed, payload-free checkpoints over the WAL hash-chain head and a
//!   parallel Merkle tree over exact WAL record hashes;
//! - a Merkle inclusion proof for the record at the checkpoint's WAL head;
//! - append-only consistency proofs between independently retained checkpoints;
//! - independent witness countersignatures with an explicit trusted-key quorum.
//!
//! The Merkle construction follows the shape of Certificate Transparency
//! consistency proofs (RFC 9162), but uses Xenia-specific BLAKE3 domain
//! separation. It is not an RFC 9162 wire-compatible implementation.
//!
//! A checkpoint signature is not an independent trust anchor. The verifier
//! must pin the host key, and a witness must retain its own latest checkpoint.
//! A candidate with a larger sequence number is not accepted merely because
//! it is larger: the witness verifies the consistency proof from its exact
//! retained checkpoint before countersigning.
//!
//! This module is deliberately in the Apache-2.0 OR MIT peer core. It does not
//! depend on the AGPL xenia-ledger crate and does not modify the human consent
//! ledger. The WAL records contain only payload-free operation metadata and
//! digests; neither checkpoints nor proofs include input, clipboard, media, or
//! file payload bytes.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier as DalekVerifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;
use thiserror::Error;

use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

/// Stable schema label for operation-evidence WAL checkpoints.
pub const OPERATION_WAL_CHECKPOINT_SCHEMA: &str = "xenia-operation-wal-checkpoint-v1";
/// Stable schema label for operation-evidence WAL consistency proofs.
pub const OPERATION_WAL_CONSISTENCY_PROOF_SCHEMA: &str = "xenia-operation-wal-consistency-proof-v1";
/// Stable schema label for operation-evidence WAL witness bundles.
pub const OPERATION_WAL_WITNESS_BUNDLE_SCHEMA: &str = "xenia-operation-wal-witness-bundle-v1";
/// Maximum distinct independent witnesses accepted in one bundle.
pub const MAX_OPERATION_WAL_WITNESSES: usize = 64;
/// Maximum nodes in one Merkle proof for the bounded WAL size.
pub const MAX_OPERATION_WAL_PROOF_NODES: usize = 64;

/// Empty-tree root for the operation WAL Merkle tree.
pub fn operation_wal_empty_merkle_root() -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"XENIA-OPERATION-WAL-MERKLE-EMPTY-V1\0");
    *hasher.finalize().as_bytes()
}

/// Domain-separated Merkle leaf derived from one exact WAL record hash.
pub fn operation_wal_merkle_leaf(record_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"XENIA-OPERATION-WAL-MERKLE-LEAF-V1\0");
    hasher.update(&[0]);
    hasher.update(record_hash);
    *hasher.finalize().as_bytes()
}

fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"XENIA-OPERATION-WAL-MERKLE-NODE-V1\0");
    hasher.update(&[1]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

fn largest_power_of_two_less_than(value: usize) -> usize {
    debug_assert!(value > 1);
    let highest_bit = (usize::BITS - 1) - (value - 1).leading_zeros();
    1_usize << highest_bit
}

/// Compute the root for ordered WAL record hashes using the CT-style
/// largest-power-of-two tree split and Xenia's BLAKE3 domain separation.
pub fn operation_wal_merkle_root(record_hashes: &[[u8; 32]]) -> [u8; 32] {
    match record_hashes.len() {
        0 => operation_wal_empty_merkle_root(),
        1 => operation_wal_merkle_leaf(&record_hashes[0]),
        count => {
            let split = largest_power_of_two_less_than(count);
            let left = operation_wal_merkle_root(&record_hashes[..split]);
            let right = operation_wal_merkle_root(&record_hashes[split..]);
            merkle_node_hash(&left, &right)
        }
    }
}

fn merkle_root_from_leaf_hashes(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => operation_wal_empty_merkle_root(),
        1 => leaf_hashes[0],
        count => {
            let split = largest_power_of_two_less_than(count);
            let left = merkle_root_from_leaf_hashes(&leaf_hashes[..split]);
            let right = merkle_root_from_leaf_hashes(&leaf_hashes[split..]);
            merkle_node_hash(&left, &right)
        }
    }
}

fn merkle_inclusion_path(
    leaf_hashes: &[[u8; 32]],
    leaf_index: usize,
) -> Result<Vec<[u8; 32]>, OperationJournalCheckpointError> {
    if leaf_index >= leaf_hashes.len() {
        return Err(OperationJournalCheckpointError::InvalidHeadInclusionProof);
    }
    if leaf_hashes.len() == 1 {
        return Ok(Vec::new());
    }
    let split = largest_power_of_two_less_than(leaf_hashes.len());
    if leaf_index < split {
        let mut path = merkle_inclusion_path(&leaf_hashes[..split], leaf_index)?;
        path.push(merkle_root_from_leaf_hashes(&leaf_hashes[split..]));
        Ok(path)
    } else {
        let mut path = merkle_inclusion_path(&leaf_hashes[split..], leaf_index - split)?;
        path.push(merkle_root_from_leaf_hashes(&leaf_hashes[..split]));
        Ok(path)
    }
}

fn verify_merkle_inclusion_path(
    leaf_hash: [u8; 32],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if tree_size == 0 || leaf_index >= tree_size || path.len() > MAX_OPERATION_WAL_PROOF_NODES {
        return false;
    }
    let Ok(mut fn_index) = usize::try_from(leaf_index) else {
        return false;
    };
    let Ok(mut sn_index) = usize::try_from(tree_size - 1) else {
        return false;
    };
    let mut root = leaf_hash;
    for sibling in path {
        if sn_index == 0 {
            return false;
        }
        if (fn_index & 1) == 1 || fn_index == sn_index {
            root = merkle_node_hash(sibling, &root);
            while fn_index != 0 && (fn_index & 1) == 0 {
                fn_index >>= 1;
                sn_index >>= 1;
            }
        } else {
            root = merkle_node_hash(&root, sibling);
        }
        fn_index >>= 1;
        sn_index >>= 1;
    }
    sn_index == 0 && root == *expected_root
}

fn merkle_subproof(
    old_size: usize,
    new_leaf_hashes: &[[u8; 32]],
    include_old_root: bool,
    proof: &mut Vec<[u8; 32]>,
) -> Result<(), OperationJournalCheckpointError> {
    let new_size = new_leaf_hashes.len();
    if old_size == 0 || old_size > new_size {
        return Err(OperationJournalCheckpointError::InvalidConsistencyProof);
    }
    if old_size == new_size {
        if !include_old_root {
            proof.push(merkle_root_from_leaf_hashes(new_leaf_hashes));
        }
        return Ok(());
    }
    let split = largest_power_of_two_less_than(new_size);
    if old_size <= split {
        merkle_subproof(old_size, &new_leaf_hashes[..split], include_old_root, proof)?;
        proof.push(merkle_root_from_leaf_hashes(&new_leaf_hashes[split..]));
    } else {
        merkle_subproof(old_size - split, &new_leaf_hashes[split..], false, proof)?;
        proof.push(merkle_root_from_leaf_hashes(&new_leaf_hashes[..split]));
    }
    Ok(())
}

/// Generate the minimal CT-style consistency path from old_size leaves to the
/// complete ordered record-hash slice.
pub fn operation_wal_consistency_path(
    record_hashes: &[[u8; 32]],
    old_size: u64,
) -> Result<Vec<[u8; 32]>, OperationJournalCheckpointError> {
    let new_size = u64::try_from(record_hashes.len())
        .map_err(|_| OperationJournalCheckpointError::InvalidConsistencyProof)?;
    if old_size > new_size {
        return Err(OperationJournalCheckpointError::InvalidConsistencyProof);
    }
    if old_size == 0 || old_size == new_size {
        return Ok(Vec::new());
    }
    let leaf_hashes = record_hashes
        .iter()
        .map(operation_wal_merkle_leaf)
        .collect::<Vec<_>>();
    let old_size = usize::try_from(old_size)
        .map_err(|_| OperationJournalCheckpointError::InvalidConsistencyProof)?;
    let mut proof = Vec::new();
    merkle_subproof(old_size, &leaf_hashes, true, &mut proof)?;
    if proof.len() > MAX_OPERATION_WAL_PROOF_NODES {
        return Err(OperationJournalCheckpointError::InvalidConsistencyProof);
    }
    Ok(proof)
}

/// Verify that a candidate Merkle root extends a previously retained root.
/// The algorithm follows RFC 9162's consistency-proof construction, with
/// Xenia-specific BLAKE3 leaf/node domains rather than the RFC's negotiated
/// hash suite.
pub fn verify_operation_wal_consistency_path(
    old_size: u64,
    new_size: u64,
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if old_size > new_size || proof.len() > MAX_OPERATION_WAL_PROOF_NODES {
        return false;
    }
    if old_size == 0 {
        return proof.is_empty()
            && *old_root == operation_wal_empty_merkle_root()
            && (new_size > 0 || *new_root == operation_wal_empty_merkle_root());
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    let Ok(mut fn_index) = usize::try_from(old_size - 1) else {
        return false;
    };
    let Ok(mut sn_index) = usize::try_from(new_size - 1) else {
        return false;
    };
    while (fn_index & 1) == 1 {
        fn_index >>= 1;
        sn_index >>= 1;
    }
    let (mut first_root, mut second_root, mut proof_index) = if fn_index == 0 {
        (*old_root, *old_root, 0)
    } else {
        let Some(first) = proof.first() else {
            return false;
        };
        (*first, *first, 1)
    };
    while proof_index < proof.len() {
        if sn_index == 0 {
            return false;
        }
        let node = &proof[proof_index];
        if (fn_index & 1) == 1 || fn_index == sn_index {
            first_root = merkle_node_hash(node, &first_root);
            second_root = merkle_node_hash(node, &second_root);
            while fn_index != 0 && (fn_index & 1) == 0 {
                fn_index >>= 1;
                sn_index >>= 1;
            }
        } else {
            second_root = merkle_node_hash(&second_root, node);
        }
        fn_index >>= 1;
        sn_index >>= 1;
        proof_index += 1;
    }
    sn_index == 0 && first_root == *old_root && second_root == *new_root
}

/// Signed, payload-free checkpoint for one durable operation WAL prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationJournalCheckpoint {
    /// Must equal OPERATION_WAL_CHECKPOINT_SCHEMA.
    pub schema: String,
    /// Authenticated session identity bound to the WAL.
    pub session_fingerprint: [u8; 32],
    /// Monotonic clock domain bound to the WAL.
    pub clock_domain: u64,
    /// Number of complete WAL records committed at this checkpoint.
    pub journal_sequence: u64,
    /// Existing WAL hash-chain head at this sequence.
    pub wal_chain_digest: [u8; 32],
    /// Merkle root over the exact ordered WAL record hashes.
    pub merkle_root: [u8; 32],
    /// Highest durable operation sequence, when the WAL has admitted an operation.
    pub last_operation_sequence: Option<u64>,
    /// Final WAL record's inclusion proof in the Merkle root.
    pub head_inclusion_proof: Vec<[u8; 32]>,
    /// Host checkpoint signing public key; verifiers must pin this separately.
    pub host_public_key: [u8; 32],
    /// Unix seconds when this checkpoint was signed.
    pub timestamp_unix_secs: u64,
    /// Ed25519 signature over the canonical checkpoint message.
    #[serde(with = "BigArray")]
    pub signature: [u8; 64],
}

/// Domain-separated signing bytes for a checkpoint.
///
/// The inputs are distinct signed fields, kept explicit to make the canonical
/// message layout auditable rather than hiding it behind a generic serializer.
#[allow(clippy::too_many_arguments)]
pub fn operation_journal_checkpoint_message(
    session_fingerprint: &[u8; 32],
    clock_domain: u64,
    journal_sequence: u64,
    wal_chain_digest: &[u8; 32],
    merkle_root: &[u8; 32],
    last_operation_sequence: Option<u64>,
    host_public_key: &[u8; 32],
    timestamp_unix_secs: u64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(256);
    message.extend_from_slice(b"XENIA-OPERATION-WAL-CHECKPOINT-V1\0");
    message.extend_from_slice(OPERATION_WAL_CHECKPOINT_SCHEMA.as_bytes());
    message.push(0);
    message.extend_from_slice(session_fingerprint);
    message.extend_from_slice(&clock_domain.to_be_bytes());
    message.extend_from_slice(&journal_sequence.to_be_bytes());
    message.extend_from_slice(wal_chain_digest);
    message.extend_from_slice(merkle_root);
    match last_operation_sequence {
        Some(sequence) => {
            message.push(1);
            message.extend_from_slice(&sequence.to_be_bytes());
        }
        None => message.push(0),
    }
    message.extend_from_slice(host_public_key);
    message.extend_from_slice(&timestamp_unix_secs.to_be_bytes());
    message
}

impl OperationJournalCheckpoint {
    /// Sign the exact, currently synced WAL head and its parallel Merkle root.
    pub fn sign(
        journal: &DurableOperationEvidenceJournal,
        signing_key: &SigningKey,
        timestamp_unix_secs: u64,
    ) -> Result<Self, OperationJournalCheckpointError> {
        if journal.is_poisoned() {
            return Err(OperationJournalCheckpointError::PoisonedJournal);
        }
        let head = journal.head_candidate();
        let record_hashes = journal.record_hashes();
        if head.journal_sequence != record_hashes.len() as u64
            || record_hashes.last().copied().unwrap_or([0; 32]) != head.wal_chain_digest
        {
            return Err(OperationJournalCheckpointError::JournalHeadMismatch);
        }
        let merkle_root = operation_wal_merkle_root(record_hashes);
        let leaf_hashes = record_hashes
            .iter()
            .map(operation_wal_merkle_leaf)
            .collect::<Vec<_>>();
        let head_inclusion_proof = if record_hashes.is_empty() {
            Vec::new()
        } else {
            merkle_inclusion_path(&leaf_hashes, leaf_hashes.len() - 1)?
        };
        let host_public_key = signing_key.verifying_key().to_bytes();
        let message = operation_journal_checkpoint_message(
            &head.session_fingerprint,
            head.clock_domain,
            head.journal_sequence,
            &head.wal_chain_digest,
            &merkle_root,
            head.last_operation_sequence,
            &host_public_key,
            timestamp_unix_secs,
        );
        Ok(Self {
            schema: OPERATION_WAL_CHECKPOINT_SCHEMA.to_string(),
            session_fingerprint: head.session_fingerprint,
            clock_domain: head.clock_domain,
            journal_sequence: head.journal_sequence,
            wal_chain_digest: head.wal_chain_digest,
            merkle_root,
            last_operation_sequence: head.last_operation_sequence,
            head_inclusion_proof,
            host_public_key,
            timestamp_unix_secs,
            signature: signing_key.sign(&message).to_bytes(),
        })
    }

    /// Verify the checkpoint signature against a separately pinned host key,
    /// its empty/non-empty root rules, and the inclusion proof for its WAL head.
    pub fn verify(
        &self,
        trusted_host_public_key: &[u8; 32],
    ) -> Result<(), OperationJournalCheckpointError> {
        if self.schema != OPERATION_WAL_CHECKPOINT_SCHEMA {
            return Err(OperationJournalCheckpointError::UnsupportedSchema {
                schema: self.schema.clone(),
            });
        }
        if &self.host_public_key != trusted_host_public_key {
            return Err(OperationJournalCheckpointError::TrustedHostKeyMismatch);
        }
        let key = VerifyingKey::from_bytes(trusted_host_public_key)
            .map_err(|_| OperationJournalCheckpointError::BadHostPublicKey)?;
        let message = operation_journal_checkpoint_message(
            &self.session_fingerprint,
            self.clock_domain,
            self.journal_sequence,
            &self.wal_chain_digest,
            &self.merkle_root,
            self.last_operation_sequence,
            &self.host_public_key,
            self.timestamp_unix_secs,
        );
        key.verify(&message, &Signature::from_bytes(&self.signature))
            .map_err(|_| OperationJournalCheckpointError::BadCheckpointSignature)?;
        if self.journal_sequence == 0 {
            if self.wal_chain_digest != [0; 32]
                || self.merkle_root != operation_wal_empty_merkle_root()
                || !self.head_inclusion_proof.is_empty()
                || self.last_operation_sequence.is_some()
            {
                return Err(OperationJournalCheckpointError::InvalidHeadInclusionProof);
            }
        } else if !verify_merkle_inclusion_path(
            operation_wal_merkle_leaf(&self.wal_chain_digest),
            self.journal_sequence - 1,
            self.journal_sequence,
            &self.head_inclusion_proof,
            &self.merkle_root,
        ) {
            return Err(OperationJournalCheckpointError::InvalidHeadInclusionProof);
        }
        Ok(())
    }

    /// Stable fingerprint over every signed checkpoint field, including signature.
    /// Verify a deployment-specific freshness policy independently of signature validity.
    pub fn verify_freshness(
        &self,
        trusted_host_public_key: &[u8; 32],
        now_unix_secs: u64,
        policy: OperationJournalCheckpointFreshnessPolicy,
    ) -> Result<(), OperationJournalCheckpointError> {
        self.verify(trusted_host_public_key)?;
        if self.timestamp_unix_secs > now_unix_secs.saturating_add(policy.max_future_skew_secs) {
            return Err(OperationJournalCheckpointError::CheckpointFromFuture {
                checkpoint: self.timestamp_unix_secs,
                now: now_unix_secs,
                maximum_skew: policy.max_future_skew_secs,
            });
        }
        if let Some(maximum_age) = policy.max_age_secs {
            let age = now_unix_secs.saturating_sub(self.timestamp_unix_secs);
            if age > maximum_age {
                return Err(OperationJournalCheckpointError::CheckpointTooOld { age, maximum_age });
            }
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<[u8; 32], OperationJournalCheckpointError> {
        self.verify(&self.host_public_key)?;
        let mut bytes = operation_journal_checkpoint_message(
            &self.session_fingerprint,
            self.clock_domain,
            self.journal_sequence,
            &self.wal_chain_digest,
            &self.merkle_root,
            self.last_operation_sequence,
            &self.host_public_key,
            self.timestamp_unix_secs,
        );
        bytes.extend_from_slice(&self.signature);
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}

/// Compact consistency path between two signed WAL checkpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationJournalConsistencyProof {
    /// Must equal OPERATION_WAL_CONSISTENCY_PROOF_SCHEMA.
    pub schema: String,
    /// Earlier checkpoint sequence.
    pub previous_sequence: u64,
    /// Candidate checkpoint sequence.
    pub candidate_sequence: u64,
    /// Minimal Merkle consistency path.
    pub nodes: Vec<[u8; 32]>,
}

impl OperationJournalConsistencyProof {
    /// Create a proof for the exact WAL record-hash sequence.
    pub fn create(
        previous: &OperationJournalCheckpoint,
        candidate: &OperationJournalCheckpoint,
        record_hashes: &[[u8; 32]],
        trusted_host_public_key: &[u8; 32],
    ) -> Result<Self, OperationJournalCheckpointError> {
        verify_checkpoint_monotonic(previous, candidate, trusted_host_public_key)?;
        if candidate.journal_sequence != record_hashes.len() as u64 {
            return Err(OperationJournalCheckpointError::JournalHeadMismatch);
        }
        if operation_wal_merkle_root(record_hashes) != candidate.merkle_root {
            return Err(OperationJournalCheckpointError::JournalHeadMismatch);
        }
        let nodes = operation_wal_consistency_path(record_hashes, previous.journal_sequence)?;
        let proof = Self {
            schema: OPERATION_WAL_CONSISTENCY_PROOF_SCHEMA.to_string(),
            previous_sequence: previous.journal_sequence,
            candidate_sequence: candidate.journal_sequence,
            nodes,
        };
        proof.verify(previous, candidate, trusted_host_public_key)?;
        Ok(proof)
    }

    /// Verify this proof against exact earlier/candidate checkpoints.
    pub fn verify(
        &self,
        previous: &OperationJournalCheckpoint,
        candidate: &OperationJournalCheckpoint,
        trusted_host_public_key: &[u8; 32],
    ) -> Result<(), OperationJournalCheckpointError> {
        if self.schema != OPERATION_WAL_CONSISTENCY_PROOF_SCHEMA {
            return Err(
                OperationJournalCheckpointError::UnsupportedConsistencyProofSchema {
                    schema: self.schema.clone(),
                },
            );
        }
        if self.previous_sequence != previous.journal_sequence
            || self.candidate_sequence != candidate.journal_sequence
        {
            return Err(OperationJournalCheckpointError::ConsistencyProofSizeMismatch);
        }
        verify_operation_journal_checkpoint_extension(
            previous,
            candidate,
            &self.nodes,
            trusted_host_public_key,
        )
    }
}

fn verify_checkpoint_monotonic(
    previous: &OperationJournalCheckpoint,
    candidate: &OperationJournalCheckpoint,
    trusted_host_public_key: &[u8; 32],
) -> Result<(), OperationJournalCheckpointError> {
    previous.verify(trusted_host_public_key)?;
    candidate.verify(trusted_host_public_key)?;
    if previous.session_fingerprint != candidate.session_fingerprint {
        return Err(OperationJournalCheckpointError::SessionMismatch);
    }
    if previous.clock_domain != candidate.clock_domain {
        return Err(OperationJournalCheckpointError::ClockDomainMismatch);
    }
    if previous.host_public_key != candidate.host_public_key {
        return Err(OperationJournalCheckpointError::HostKeyChanged);
    }
    if candidate.timestamp_unix_secs < previous.timestamp_unix_secs {
        return Err(OperationJournalCheckpointError::TimestampRegressed);
    }
    if candidate.journal_sequence < previous.journal_sequence {
        return Err(OperationJournalCheckpointError::JournalSequenceRegressed);
    }
    match (
        previous.last_operation_sequence,
        candidate.last_operation_sequence,
    ) {
        (Some(old), Some(new)) if new < old => {
            return Err(OperationJournalCheckpointError::OperationSequenceRegressed);
        }
        (Some(_), None) => {
            return Err(OperationJournalCheckpointError::OperationSequenceRegressed);
        }
        _ => {}
    }
    if candidate.journal_sequence == previous.journal_sequence
        && (candidate.wal_chain_digest != previous.wal_chain_digest
            || candidate.merkle_root != previous.merkle_root
            || candidate.last_operation_sequence != previous.last_operation_sequence)
    {
        return Err(OperationJournalCheckpointError::ForkAtSameHeight);
    }
    Ok(())
}

fn verify_operation_journal_checkpoint_extension(
    previous: &OperationJournalCheckpoint,
    candidate: &OperationJournalCheckpoint,
    proof: &[[u8; 32]],
    trusted_host_public_key: &[u8; 32],
) -> Result<(), OperationJournalCheckpointError> {
    verify_checkpoint_monotonic(previous, candidate, trusted_host_public_key)?;
    if !verify_operation_wal_consistency_path(
        previous.journal_sequence,
        candidate.journal_sequence,
        &previous.merkle_root,
        &candidate.merkle_root,
        proof,
    ) {
        return Err(OperationJournalCheckpointError::InvalidConsistencyProof);
    }
    Ok(())
}

/// Freshness policy for a retained operation-WAL checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationJournalCheckpointFreshnessPolicy {
    /// Maximum accepted checkpoint age, or None to disable the age limit.
    pub max_age_secs: Option<u64>,
    /// Maximum accepted positive clock skew.
    pub max_future_skew_secs: u64,
}

impl Default for OperationJournalCheckpointFreshnessPolicy {
    fn default() -> Self {
        Self {
            max_age_secs: None,
            max_future_skew_secs: 300,
        }
    }
}

/// Independent witness signature over one exact checkpoint transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationJournalWitnessSignature {
    /// Witness Ed25519 public key.
    pub witness_public_key: [u8; 32],
    /// Unix seconds when the witness accepted the candidate checkpoint.
    pub timestamp_unix_secs: u64,
    /// Ed25519 signature over the canonical witness message.
    #[serde(with = "BigArray")]
    pub signature: [u8; 64],
}

/// Checkpoint transition and independent signatures. The optional previous
/// checkpoint is the exact prior anchor against which witnesses verified the
/// consistency path. Callers must also compare it with their independently
/// retained latest checkpoint before accepting the bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationJournalWitnessBundle {
    /// Must equal OPERATION_WAL_WITNESS_BUNDLE_SCHEMA.
    pub schema: String,
    /// Exact checkpoint retained by the witness before this transition.
    pub previous_checkpoint: Option<OperationJournalCheckpoint>,
    /// Candidate checkpoint independently witnessed.
    pub checkpoint: OperationJournalCheckpoint,
    /// Merkle append-only proof from the previous checkpoint, if one exists.
    pub consistency_proof: Option<OperationJournalConsistencyProof>,
    /// Distinct witness signatures over this transition.
    pub witnesses: Vec<OperationJournalWitnessSignature>,
}

/// Domain-separated bytes independently signed by a WAL witness.
pub fn operation_journal_witness_message(
    candidate_checkpoint_fingerprint: &[u8; 32],
    previous_checkpoint_fingerprint: Option<&[u8; 32]>,
    witness_public_key: &[u8; 32],
    timestamp_unix_secs: u64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(160);
    message.extend_from_slice(b"XENIA-OPERATION-WAL-WITNESS-V1\0");
    message.extend_from_slice(OPERATION_WAL_WITNESS_BUNDLE_SCHEMA.as_bytes());
    message.push(0);
    message.extend_from_slice(candidate_checkpoint_fingerprint);
    match previous_checkpoint_fingerprint {
        Some(fingerprint) => {
            message.push(1);
            message.extend_from_slice(fingerprint);
        }
        None => message.push(0),
    }
    message.extend_from_slice(witness_public_key);
    message.extend_from_slice(&timestamp_unix_secs.to_be_bytes());
    message
}

impl OperationJournalWitnessBundle {
    /// Create an initial trust-on-first-use anchor or a verified transition
    /// from a witness's exact previously retained checkpoint.
    pub fn new(
        previous_checkpoint: Option<OperationJournalCheckpoint>,
        checkpoint: OperationJournalCheckpoint,
        consistency_proof: Option<OperationJournalConsistencyProof>,
        trusted_host_public_key: &[u8; 32],
    ) -> Result<Self, OperationJournalCheckpointError> {
        checkpoint.verify(trusted_host_public_key)?;
        match (&previous_checkpoint, &consistency_proof) {
            (None, None) => {}
            (Some(previous), Some(proof)) => {
                proof.verify(previous, &checkpoint, trusted_host_public_key)?;
            }
            _ => return Err(OperationJournalCheckpointError::MissingConsistencyProof),
        }
        Ok(Self {
            schema: OPERATION_WAL_WITNESS_BUNDLE_SCHEMA.to_string(),
            previous_checkpoint,
            checkpoint,
            consistency_proof,
            witnesses: Vec::new(),
        })
    }

    /// Countersign only after the bundle's host signature and consistency
    /// proof have verified against the witness's pinned host key.
    pub fn sign_with(
        &mut self,
        witness_signing_key: &SigningKey,
        trusted_host_public_key: &[u8; 32],
        timestamp_unix_secs: u64,
    ) -> Result<(), OperationJournalCheckpointError> {
        self.verify_transition(trusted_host_public_key)?;
        if timestamp_unix_secs < self.checkpoint.timestamp_unix_secs {
            return Err(OperationJournalCheckpointError::WitnessPredatesCheckpoint);
        }
        if self.witnesses.len() >= MAX_OPERATION_WAL_WITNESSES {
            return Err(OperationJournalCheckpointError::TooManyWitnesses {
                count: self.witnesses.len() + 1,
                maximum: MAX_OPERATION_WAL_WITNESSES,
            });
        }
        let witness_public_key = witness_signing_key.verifying_key().to_bytes();
        if witness_public_key == self.checkpoint.host_public_key {
            return Err(OperationJournalCheckpointError::WitnessKeyEqualsHostKey);
        }
        if self
            .witnesses
            .iter()
            .any(|w| w.witness_public_key == witness_public_key)
        {
            return Err(OperationJournalCheckpointError::DuplicateWitness);
        }
        let candidate_fingerprint = self.checkpoint.fingerprint()?;
        let previous_fingerprint = self
            .previous_checkpoint
            .as_ref()
            .map(OperationJournalCheckpoint::fingerprint)
            .transpose()?;
        let message = operation_journal_witness_message(
            &candidate_fingerprint,
            previous_fingerprint.as_ref(),
            &witness_public_key,
            timestamp_unix_secs,
        );
        self.witnesses.push(OperationJournalWitnessSignature {
            witness_public_key,
            timestamp_unix_secs,
            signature: witness_signing_key.sign(&message).to_bytes(),
        });
        Ok(())
    }

    /// Verify the checkpoint transition and a quorum of distinct, trusted
    /// witness keys. expected_previous must be the caller's independently
    /// retained checkpoint; the bundle cannot nominate its own trust anchor.
    pub fn verify_quorum(
        &self,
        expected_previous: Option<&OperationJournalCheckpoint>,
        trusted_host_public_key: &[u8; 32],
        trusted_witness_keys: &[[u8; 32]],
        minimum_quorum: usize,
    ) -> Result<(), OperationJournalCheckpointError> {
        if minimum_quorum == 0 {
            return Err(OperationJournalCheckpointError::ZeroWitnessQuorum);
        }
        if self.schema != OPERATION_WAL_WITNESS_BUNDLE_SCHEMA {
            return Err(
                OperationJournalCheckpointError::UnsupportedWitnessBundleSchema {
                    schema: self.schema.clone(),
                },
            );
        }
        if self.witnesses.len() > MAX_OPERATION_WAL_WITNESSES {
            return Err(OperationJournalCheckpointError::TooManyWitnesses {
                count: self.witnesses.len(),
                maximum: MAX_OPERATION_WAL_WITNESSES,
            });
        }
        match (&self.previous_checkpoint, expected_previous) {
            (None, None) => {}
            (Some(bundle_previous), Some(expected)) if bundle_previous == expected => {}
            _ => return Err(OperationJournalCheckpointError::PreviousCheckpointMismatch),
        }
        self.verify_transition(trusted_host_public_key)?;
        let trusted = trusted_witness_keys
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        let candidate_fingerprint = self.checkpoint.fingerprint()?;
        let previous_fingerprint = self
            .previous_checkpoint
            .as_ref()
            .map(OperationJournalCheckpoint::fingerprint)
            .transpose()?;
        let mut seen = BTreeSet::new();
        for witness in &self.witnesses {
            if witness.timestamp_unix_secs < self.checkpoint.timestamp_unix_secs {
                return Err(OperationJournalCheckpointError::WitnessPredatesCheckpoint);
            }
            if !seen.insert(witness.witness_public_key) {
                return Err(OperationJournalCheckpointError::DuplicateWitness);
            }
            if witness.witness_public_key == self.checkpoint.host_public_key {
                return Err(OperationJournalCheckpointError::WitnessKeyEqualsHostKey);
            }
            if !trusted.contains(&witness.witness_public_key) {
                return Err(OperationJournalCheckpointError::UntrustedWitness);
            }
            let key = VerifyingKey::from_bytes(&witness.witness_public_key)
                .map_err(|_| OperationJournalCheckpointError::BadWitnessPublicKey)?;
            let message = operation_journal_witness_message(
                &candidate_fingerprint,
                previous_fingerprint.as_ref(),
                &witness.witness_public_key,
                witness.timestamp_unix_secs,
            );
            key.verify(&message, &Signature::from_bytes(&witness.signature))
                .map_err(|_| OperationJournalCheckpointError::BadWitnessSignature)?;
        }
        if seen.len() < minimum_quorum {
            return Err(OperationJournalCheckpointError::WitnessQuorumNotMet {
                verified: seen.len(),
                required: minimum_quorum,
            });
        }
        Ok(())
    }

    /// Verify quorum, host checkpoint freshness and witness timestamp skew.
    pub fn verify_quorum_with_freshness(
        &self,
        expected_previous: Option<&OperationJournalCheckpoint>,
        trusted_host_public_key: &[u8; 32],
        trusted_witness_keys: &[[u8; 32]],
        minimum_quorum: usize,
        now_unix_secs: u64,
        freshness: OperationJournalCheckpointFreshnessPolicy,
    ) -> Result<(), OperationJournalCheckpointError> {
        self.verify_quorum(
            expected_previous,
            trusted_host_public_key,
            trusted_witness_keys,
            minimum_quorum,
        )?;
        self.checkpoint
            .verify_freshness(trusted_host_public_key, now_unix_secs, freshness)?;
        let maximum_timestamp = now_unix_secs.saturating_add(freshness.max_future_skew_secs);
        if self
            .witnesses
            .iter()
            .any(|witness| witness.timestamp_unix_secs > maximum_timestamp)
        {
            return Err(OperationJournalCheckpointError::WitnessFromFuture);
        }
        Ok(())
    }

    fn verify_transition(
        &self,
        trusted_host_public_key: &[u8; 32],
    ) -> Result<(), OperationJournalCheckpointError> {
        self.checkpoint.verify(trusted_host_public_key)?;
        match (&self.previous_checkpoint, &self.consistency_proof) {
            (None, None) => Ok(()),
            (Some(previous), Some(proof)) => {
                proof.verify(previous, &self.checkpoint, trusted_host_public_key)
            }
            _ => Err(OperationJournalCheckpointError::MissingConsistencyProof),
        }
    }
}

/// Errors from checkpoint, Merkle proof, or witness verification.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum OperationJournalCheckpointError {
    /// The checkpoint schema is unknown.
    #[error("unsupported operation WAL checkpoint schema: {schema}")]
    UnsupportedSchema { schema: String },
    /// The consistency proof schema is unknown.
    #[error("unsupported operation WAL consistency proof schema: {schema}")]
    UnsupportedConsistencyProofSchema { schema: String },
    /// The witness bundle schema is unknown.
    #[error("unsupported operation WAL witness bundle schema: {schema}")]
    UnsupportedWitnessBundleSchema { schema: String },
    /// The WAL writer was poisoned by a failed append/sync.
    #[error("cannot checkpoint a poisoned operation WAL writer")]
    PoisonedJournal,
    /// A checkpoint timestamp is too far in the future.
    #[error(
        "operation WAL checkpoint timestamp {checkpoint} exceeds now {now} plus skew {maximum_skew}"
    )]
    CheckpointFromFuture {
        /// Signed checkpoint timestamp.
        checkpoint: u64,
        /// Verifier time.
        now: u64,
        /// Maximum accepted future skew.
        maximum_skew: u64,
    },
    /// A checkpoint exceeded the configured freshness age.
    #[error("operation WAL checkpoint age {age} seconds exceeds maximum {maximum_age}")]
    CheckpointTooOld {
        /// Observed age.
        age: u64,
        /// Maximum accepted age.
        maximum_age: u64,
    },
    /// A host key attempted to count as its own independent witness.
    #[error("operation WAL host key cannot also be a witness key")]
    WitnessKeyEqualsHostKey,
    /// The checkpoint's host key was malformed.
    #[error("operation WAL checkpoint host public key is malformed")]
    BadHostPublicKey,
    /// The checkpoint's host key did not match the separately pinned key.
    #[error("operation WAL checkpoint host key does not match pinned host key")]
    TrustedHostKeyMismatch,
    /// The host checkpoint signature did not verify.
    #[error("operation WAL checkpoint signature is invalid")]
    BadCheckpointSignature,
    /// The in-memory record-hash list disagreed with the durable WAL head.
    #[error("operation WAL sequence/head does not match ordered record hashes")]
    JournalHeadMismatch,
    /// The head record was not included in the checkpoint's Merkle root.
    #[error("operation WAL head inclusion proof is invalid")]
    InvalidHeadInclusionProof,
    /// The supplied Merkle consistency proof is malformed or invalid.
    #[error("operation WAL Merkle consistency proof is invalid")]
    InvalidConsistencyProof,
    /// The checkpoint sequence and proof sizes did not match.
    #[error("operation WAL consistency proof sizes do not match checkpoints")]
    ConsistencyProofSizeMismatch,
    /// Candidate and previous checkpoint identify different sessions.
    #[error("operation WAL checkpoint session fingerprint changed")]
    SessionMismatch,
    /// Candidate and previous checkpoint use different clock domains.
    #[error("operation WAL checkpoint clock domain changed")]
    ClockDomainMismatch,
    /// Candidate checkpoint changed its host signing key without a key transition.
    #[error("operation WAL checkpoint host key changed")]
    HostKeyChanged,
    /// The candidate checkpoint timestamp regressed.
    #[error("operation WAL checkpoint timestamp regressed")]
    TimestampRegressed,
    /// The candidate WAL sequence regressed.
    #[error("operation WAL checkpoint sequence regressed")]
    JournalSequenceRegressed,
    /// The operation sequence high-water regressed.
    #[error("operation WAL last-operation sequence regressed")]
    OperationSequenceRegressed,
    /// Two checkpoints at the same height committed to different state.
    #[error("operation WAL fork detected at the same journal sequence")]
    ForkAtSameHeight,
    /// A proof is missing or not paired with a previous checkpoint.
    #[error("operation WAL consistency proof is missing or malformed")]
    MissingConsistencyProof,
    /// Witness timestamp predates its checkpoint.
    #[error("operation WAL witness signature predates its checkpoint")]
    WitnessPredatesCheckpoint,
    /// Witness timestamp is outside the caller's accepted future skew.
    #[error("operation WAL witness signature timestamp is too far in the future")]
    WitnessFromFuture,
    /// Duplicate witness keys were included.
    #[error("duplicate operation WAL witness key")]
    DuplicateWitness,
    /// A witness key is outside the caller's configured trust set.
    #[error("operation WAL witness key is not trusted")]
    UntrustedWitness,
    /// A witness key was malformed.
    #[error("operation WAL witness public key is malformed")]
    BadWitnessPublicKey,
    /// A witness signature failed verification.
    #[error("operation WAL witness signature is invalid")]
    BadWitnessSignature,
    /// Witness bundle exceeded its bound.
    #[error("operation WAL witness bundle has {count} signatures; maximum is {maximum}")]
    TooManyWitnesses { count: usize, maximum: usize },
    /// A zero witness quorum was requested.
    #[error("operation WAL witness quorum must be greater than zero")]
    ZeroWitnessQuorum,
    /// Trusted witness quorum was not met.
    #[error("operation WAL witness quorum not met: verified={verified}, required={required}")]
    WitnessQuorumNotMet { verified: usize, required: usize },
    /// Embedded previous checkpoint did not match the verifier's retained one.
    #[error("operation WAL bundle previous checkpoint differs from retained checkpoint")]
    PreviousCheckpointMismatch,
}

/// Build a checkpoint from an already replayed WAL using the configured host
/// evidence-signing key. Exposed as a convenience for callers that hold the WAL.
pub fn sign_operation_journal_checkpoint(
    journal: &DurableOperationEvidenceJournal,
    signing_key: &SigningKey,
    timestamp_unix_secs: u64,
) -> Result<OperationJournalCheckpoint, OperationJournalCheckpointError> {
    OperationJournalCheckpoint::sign(journal, signing_key, timestamp_unix_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m1_session::M1Permission;
    use crate::operation_evidence::{OperationContext, OperationDirection, OperationId};
    use std::fs;
    use std::path::{Path, PathBuf};

    fn temp_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "xenia-operation-checkpoint-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&path)
            .unwrap_or_else(|error| panic!("create checkpoint test directory: {error}"));
        path
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_dir_all(path);
    }

    fn record_hashes(count: usize) -> Vec<[u8; 32]> {
        (0..count)
            .map(|index| {
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"XENIA-TEST-WAL-RECORD-V1\0");
                hasher.update(&(index as u64).to_le_bytes());
                *hasher.finalize().as_bytes()
            })
            .collect()
    }

    fn checkpoint(
        records: &[[u8; 32]],
        session_fingerprint: [u8; 32],
        clock_domain: u64,
        signing_key: &SigningKey,
        timestamp_unix_secs: u64,
    ) -> OperationJournalCheckpoint {
        let merkle_root = operation_wal_merkle_root(records);
        let journal_sequence = records.len() as u64;
        let wal_chain_digest = records.last().copied().unwrap_or([0; 32]);
        let head_inclusion_proof = if records.is_empty() {
            Vec::new()
        } else {
            let leaves = records
                .iter()
                .map(operation_wal_merkle_leaf)
                .collect::<Vec<_>>();
            merkle_inclusion_path(&leaves, leaves.len() - 1).unwrap()
        };
        let last_operation_sequence = if records.is_empty() {
            None
        } else {
            Some(journal_sequence)
        };
        let host_public_key = signing_key.verifying_key().to_bytes();
        let message = operation_journal_checkpoint_message(
            &session_fingerprint,
            clock_domain,
            journal_sequence,
            &wal_chain_digest,
            &merkle_root,
            last_operation_sequence,
            &host_public_key,
            timestamp_unix_secs,
        );
        OperationJournalCheckpoint {
            schema: OPERATION_WAL_CHECKPOINT_SCHEMA.to_string(),
            session_fingerprint,
            clock_domain,
            journal_sequence,
            wal_chain_digest,
            merkle_root,
            last_operation_sequence,
            head_inclusion_proof,
            host_public_key,
            timestamp_unix_secs,
            signature: signing_key.sign(&message).to_bytes(),
        }
    }

    #[test]
    fn merkle_root_is_stable_and_domain_separated() {
        let records = record_hashes(8);
        let first_root = operation_wal_merkle_root(&records);
        let repeated_root = operation_wal_merkle_root(&records);
        assert_eq!(first_root, repeated_root);
        assert_ne!(first_root, operation_wal_empty_merkle_root());
        let mut changed = records.clone();
        changed[3][0] ^= 1;
        assert_ne!(
            operation_wal_merkle_root(&records),
            operation_wal_merkle_root(&changed)
        );
    }

    #[test]
    fn merkle_consistency_proofs_cover_all_small_prefixes_and_boundaries() {
        for new_size in 1..=96 {
            let records = record_hashes(new_size);
            for old_size in 0..=new_size {
                let old_root = operation_wal_merkle_root(&records[..old_size]);
                let new_root = operation_wal_merkle_root(&records);
                let proof = operation_wal_consistency_path(&records, old_size as u64).unwrap();
                assert!(
                    verify_operation_wal_consistency_path(
                        old_size as u64,
                        new_size as u64,
                        &old_root,
                        &new_root,
                        &proof,
                    ),
                    "valid extension rejected: old={old_size}, new={new_size}"
                );
                if !proof.is_empty() {
                    let mut altered = proof.clone();
                    altered[0][0] ^= 1;
                    assert!(
                        !verify_operation_wal_consistency_path(
                            old_size as u64,
                            new_size as u64,
                            &old_root,
                            &new_root,
                            &altered,
                        ),
                        "altered proof accepted: old={old_size}, new={new_size}"
                    );
                }
            }
        }
    }

    #[test]
    fn consistency_proof_rejects_size_root_and_truncation_tampering() {
        let records = record_hashes(37);
        let old_root = operation_wal_merkle_root(&records[..13]);
        let new_root = operation_wal_merkle_root(&records);
        let proof = operation_wal_consistency_path(&records, 13).unwrap();
        assert!(!verify_operation_wal_consistency_path(
            12, 37, &old_root, &new_root, &proof
        ));
        assert!(!verify_operation_wal_consistency_path(
            13, 36, &old_root, &new_root, &proof
        ));
        assert!(!verify_operation_wal_consistency_path(
            13, 37, &old_root, &[99; 32], &proof
        ));
        let mut truncated = proof.clone();
        truncated.pop();
        assert!(!verify_operation_wal_consistency_path(
            13, 37, &old_root, &new_root, &truncated
        ));
        let mut extra = proof;
        extra.push([1; 32]);
        assert!(!verify_operation_wal_consistency_path(
            13, 37, &old_root, &new_root, &extra
        ));
    }

    #[test]
    fn checkpoint_binds_wal_head_and_rejects_untrusted_keys() {
        let host = SigningKey::from_bytes(&[7; 32]);
        let trusted = host.verifying_key().to_bytes();
        let records = record_hashes(17);
        let checkpoint = checkpoint(&records, [1; 32], 55, &host, 1_000);
        checkpoint.verify(&trusted).unwrap();
        assert!(matches!(
            checkpoint.verify(&[9; 32]),
            Err(OperationJournalCheckpointError::TrustedHostKeyMismatch)
        ));
        let mut forged = checkpoint.clone();
        forged.wal_chain_digest[0] ^= 1;
        assert!(matches!(
            forged.verify(&trusted),
            Err(OperationJournalCheckpointError::BadCheckpointSignature)
                | Err(OperationJournalCheckpointError::InvalidHeadInclusionProof)
        ));
    }

    #[test]
    fn checkpoint_extension_requires_real_merkle_append_only_proof() {
        let host = SigningKey::from_bytes(&[8; 32]);
        let trusted = host.verifying_key().to_bytes();
        let records = record_hashes(40);
        let previous = checkpoint(&records[..13], [2; 32], 88, &host, 1_000);
        let candidate = checkpoint(&records, [2; 32], 88, &host, 1_100);
        let nodes = operation_wal_consistency_path(&records, 13).unwrap();
        verify_operation_journal_checkpoint_extension(&previous, &candidate, &nodes, &trusted)
            .unwrap();

        let mut forked_records = records.clone();
        forked_records[6][7] ^= 1;
        let forked = checkpoint(&forked_records, [2; 32], 88, &host, 1_100);
        let forged_proof = operation_wal_consistency_path(&forked_records, 13).unwrap();
        assert!(matches!(
            verify_operation_journal_checkpoint_extension(
                &previous,
                &forked,
                &forged_proof,
                &trusted
            ),
            Err(OperationJournalCheckpointError::InvalidConsistencyProof)
        ));
    }

    #[test]
    fn independent_witness_quorum_signs_exact_checkpoint_transition() {
        let host = SigningKey::from_bytes(&[11; 32]);
        let host_public_key = host.verifying_key().to_bytes();
        let records = record_hashes(29);
        let previous = checkpoint(&records[..9], [3; 32], 99, &host, 2_000);
        let candidate = checkpoint(&records, [3; 32], 99, &host, 2_100);
        let nodes = operation_wal_consistency_path(&records, previous.journal_sequence).unwrap();
        let proof = OperationJournalConsistencyProof {
            schema: OPERATION_WAL_CONSISTENCY_PROOF_SCHEMA.to_string(),
            previous_sequence: previous.journal_sequence,
            candidate_sequence: candidate.journal_sequence,
            nodes,
        };
        let mut bundle = OperationJournalWitnessBundle::new(
            Some(previous.clone()),
            candidate,
            Some(proof),
            &host_public_key,
        )
        .unwrap();
        let witness_a = SigningKey::from_bytes(&[12; 32]);
        let witness_b = SigningKey::from_bytes(&[13; 32]);
        bundle
            .sign_with(&witness_a, &host_public_key, 2_101)
            .unwrap();
        bundle
            .sign_with(&witness_b, &host_public_key, 2_102)
            .unwrap();
        let trusted = [
            witness_a.verifying_key().to_bytes(),
            witness_b.verifying_key().to_bytes(),
        ];
        bundle
            .verify_quorum(Some(&previous), &host_public_key, &trusted, 2)
            .unwrap();
        assert!(matches!(
            bundle.verify_quorum(Some(&previous), &host_public_key, &trusted, 3),
            Err(OperationJournalCheckpointError::WitnessQuorumNotMet {
                verified: 2,
                required: 3
            })
        ));
        assert!(matches!(
            bundle.verify_quorum(None, &host_public_key, &trusted, 2),
            Err(OperationJournalCheckpointError::PreviousCheckpointMismatch)
        ));
    }

    #[test]
    fn witness_refuses_candidate_that_does_not_extend_its_retained_checkpoint() {
        let host = SigningKey::from_bytes(&[21; 32]);
        let host_public_key = host.verifying_key().to_bytes();
        let records = record_hashes(22);
        let retained = checkpoint(&records[..8], [4; 32], 101, &host, 3_000);
        let mut divergent_records = records.clone();
        divergent_records[2][0] ^= 0x80;
        let divergent_candidate = checkpoint(&divergent_records, [4; 32], 101, &host, 3_100);
        let forged_proof =
            operation_wal_consistency_path(&divergent_records, retained.journal_sequence).unwrap();
        assert!(matches!(
            verify_operation_journal_checkpoint_extension(
                &retained,
                &divergent_candidate,
                &forged_proof,
                &host_public_key,
            ),
            Err(OperationJournalCheckpointError::InvalidConsistencyProof)
        ));
    }

    #[test]
    fn merkle_inclusion_paths_cover_every_leaf_position() {
        for tree_size in 1..=96 {
            let records = record_hashes(tree_size);
            let leaves = records
                .iter()
                .map(operation_wal_merkle_leaf)
                .collect::<Vec<_>>();
            let root = operation_wal_merkle_root(&records);
            for leaf_index in 0..tree_size {
                let path = merkle_inclusion_path(&leaves, leaf_index).unwrap();
                assert!(
                    verify_merkle_inclusion_path(
                        leaves[leaf_index],
                        leaf_index as u64,
                        tree_size as u64,
                        &path,
                        &root,
                    ),
                    "valid inclusion proof rejected: index={leaf_index}, size={tree_size}"
                );
                if !path.is_empty() {
                    let mut altered = path.clone();
                    altered[0][0] ^= 1;
                    assert!(
                        !verify_merkle_inclusion_path(
                            leaves[leaf_index],
                            leaf_index as u64,
                            tree_size as u64,
                            &altered,
                            &root,
                        ),
                        "altered inclusion proof accepted: index={leaf_index}, size={tree_size}"
                    );
                }
            }
        }
    }

    #[test]
    fn durable_wal_replay_reproduces_the_same_checkpoint() {
        let dir = temp_dir();
        let path = dir.join("session.wal");
        let session = [41; 32];
        let host = SigningKey::from_bytes(&[42; 32]);
        let context = OperationContext {
            session_fingerprint: session,
            lane: M1Permission::InjectInput,
            direction: OperationDirection::ViewerToHost,
            resource_digest: [3; 32],
            consent_reference_digest: [4; 32],
            policy_digest: [5; 32],
            authority_commitment_digest: Some([6; 32]),
            authority_epoch: Some(7),
        };
        let original_checkpoint;
        {
            let mut journal = DurableOperationEvidenceJournal::open(&path, session, 900)
                .unwrap_or_else(|error| panic!("open original WAL: {error}"));
            journal
                .admit(OperationId([42; 16]), 1, context, 1, [10; 32])
                .unwrap_or_else(|error| panic!("durable admission: {error}"));
            journal
                .mark_attempted(OperationId([42; 16]), 2, [11; 32])
                .unwrap_or_else(|error| panic!("durable attempt: {error}"));
            journal
                .mark_committed(OperationId([42; 16]), 3, [12; 32])
                .unwrap_or_else(|error| panic!("durable commit: {error}"));
            original_checkpoint = OperationJournalCheckpoint::sign(&journal, &host, 1000)
                .unwrap_or_else(|error| panic!("sign initial checkpoint: {error}"));
            assert_eq!(
                journal.record_hashes().len() as u64,
                journal.journal_sequence()
            );
        }
        {
            let journal = DurableOperationEvidenceJournal::open(&path, session, 900)
                .unwrap_or_else(|error| panic!("reopen WAL: {error}"));
            let restored_checkpoint = OperationJournalCheckpoint::sign(&journal, &host, 1000)
                .unwrap_or_else(|error| panic!("sign restored checkpoint: {error}"));
            assert_eq!(restored_checkpoint, original_checkpoint);
            assert_eq!(
                journal.record_hashes().last().copied(),
                Some(journal.wal_chain_digest())
            );
        }
        cleanup(&dir);
    }

    #[test]
    fn checkpoints_reject_clock_session_and_host_key_changes() {
        let host = SigningKey::from_bytes(&[51; 32]);
        let trusted = host.verifying_key().to_bytes();
        let records = record_hashes(11);
        let previous = checkpoint(&records[..6], [5; 32], 111, &host, 10);
        let wrong_session = checkpoint(&records, [6; 32], 111, &host, 11);
        assert_eq!(
            verify_checkpoint_monotonic(&previous, &wrong_session, &trusted),
            Err(OperationJournalCheckpointError::SessionMismatch)
        );
        let wrong_clock = checkpoint(&records, [5; 32], 112, &host, 11);
        assert_eq!(
            verify_checkpoint_monotonic(&previous, &wrong_clock, &trusted),
            Err(OperationJournalCheckpointError::ClockDomainMismatch)
        );
        let other_host = SigningKey::from_bytes(&[52; 32]);
        let changed_key = checkpoint(&records, [5; 32], 111, &other_host, 11);
        assert_eq!(
            verify_checkpoint_monotonic(&previous, &changed_key, &trusted),
            Err(OperationJournalCheckpointError::TrustedHostKeyMismatch)
        );
    }

    #[test]
    fn first_checkpoint_can_be_pinned_as_an_explicit_trust_on_first_use_anchor() {
        let host = SigningKey::from_bytes(&[61; 32]);
        let trusted_host = host.verifying_key().to_bytes();
        let records = record_hashes(19);
        let initial = checkpoint(&records, [7; 32], 222, &host, 50);
        let mut bundle =
            OperationJournalWitnessBundle::new(None, initial, None, &trusted_host).unwrap();
        let witness = SigningKey::from_bytes(&[62; 32]);
        bundle.sign_with(&witness, &trusted_host, 51).unwrap();
        bundle
            .verify_quorum(
                None,
                &trusted_host,
                &[witness.verifying_key().to_bytes()],
                1,
            )
            .unwrap();
    }

    #[test]
    fn checkpoint_freshness_enforces_age_and_future_skew() {
        let host = SigningKey::from_bytes(&[71; 32]);
        let trusted = host.verifying_key().to_bytes();
        let cp = checkpoint(&record_hashes(3), [8; 32], 301, &host, 1_000);
        assert!(
            cp.verify_freshness(
                &trusted,
                1_010,
                OperationJournalCheckpointFreshnessPolicy {
                    max_age_secs: Some(20),
                    max_future_skew_secs: 2,
                },
            )
            .is_ok()
        );
        assert!(matches!(
            cp.verify_freshness(
                &trusted,
                1_100,
                OperationJournalCheckpointFreshnessPolicy {
                    max_age_secs: Some(30),
                    max_future_skew_secs: 2,
                },
            ),
            Err(OperationJournalCheckpointError::CheckpointTooOld { .. })
        ));
        assert!(matches!(
            cp.verify_freshness(
                &trusted,
                900,
                OperationJournalCheckpointFreshnessPolicy {
                    max_age_secs: None,
                    max_future_skew_secs: 2,
                },
            ),
            Err(OperationJournalCheckpointError::CheckpointFromFuture { .. })
        ));
    }

    #[test]
    fn host_checkpoint_key_cannot_satisfy_independent_witness_quorum() {
        let host = SigningKey::from_bytes(&[81; 32]);
        let host_public_key = host.verifying_key().to_bytes();
        let initial = checkpoint(&record_hashes(5), [9; 32], 401, &host, 100);
        let mut bundle =
            OperationJournalWitnessBundle::new(None, initial, None, &host_public_key).unwrap();
        assert_eq!(
            bundle.sign_with(&host, &host_public_key, 101),
            Err(OperationJournalCheckpointError::WitnessKeyEqualsHostKey)
        );
    }

    #[test]
    fn empty_checkpoint_extends_to_nonempty_checkpoint() {
        let host = SigningKey::from_bytes(&[91; 32]);
        let trusted = host.verifying_key().to_bytes();
        let empty = checkpoint(&[], [10; 32], 501, &host, 100);
        let records = record_hashes(5);
        let nonempty = checkpoint(&records, [10; 32], 501, &host, 101);
        let proof = operation_wal_consistency_path(&records, 0).unwrap();
        assert!(proof.is_empty());
        verify_operation_journal_checkpoint_extension(&empty, &nonempty, &proof, &trusted).unwrap();
        let empty_root = operation_wal_empty_merkle_root();
        assert!(verify_operation_wal_consistency_path(
            0,
            0,
            &empty_root,
            &empty_root,
            &[]
        ));
        assert!(!verify_operation_wal_consistency_path(
            0,
            0,
            &empty_root,
            &[17; 32],
            &[]
        ));
    }

    #[test]
    fn witness_quorum_freshness_checks_both_checkpoint_and_witness_times() {
        let host = SigningKey::from_bytes(&[101; 32]);
        let host_public_key = host.verifying_key().to_bytes();
        let witness = SigningKey::from_bytes(&[102; 32]);
        let initial = checkpoint(&record_hashes(7), [11; 32], 601, &host, 2_000);
        let mut bundle =
            OperationJournalWitnessBundle::new(None, initial, None, &host_public_key).unwrap();
        bundle.sign_with(&witness, &host_public_key, 2_001).unwrap();
        let trusted_witness = [witness.verifying_key().to_bytes()];
        let policy = OperationJournalCheckpointFreshnessPolicy {
            max_age_secs: Some(20),
            max_future_skew_secs: 2,
        };
        bundle
            .verify_quorum_with_freshness(
                None,
                &host_public_key,
                &trusted_witness,
                1,
                2_010,
                policy,
            )
            .unwrap();
        assert!(matches!(
            bundle.verify_quorum_with_freshness(
                None,
                &host_public_key,
                &trusted_witness,
                1,
                2_100,
                policy,
            ),
            Err(OperationJournalCheckpointError::CheckpointTooOld { .. })
        ));
    }

    #[test]
    fn duplicate_and_untrusted_witness_signatures_are_rejected() {
        let host = SigningKey::from_bytes(&[111; 32]);
        let host_public_key = host.verifying_key().to_bytes();
        let witness = SigningKey::from_bytes(&[112; 32]);
        let untrusted_witness = SigningKey::from_bytes(&[113; 32]);
        let initial = checkpoint(&record_hashes(4), [12; 32], 701, &host, 3_000);
        let mut bundle =
            OperationJournalWitnessBundle::new(None, initial, None, &host_public_key).unwrap();
        bundle.sign_with(&witness, &host_public_key, 3_001).unwrap();
        let trusted = [witness.verifying_key().to_bytes()];
        let duplicate = bundle.witnesses[0].clone();
        bundle.witnesses.push(duplicate);
        assert_eq!(
            bundle.verify_quorum(None, &host_public_key, &trusted, 1),
            Err(OperationJournalCheckpointError::DuplicateWitness)
        );
        bundle.witnesses.truncate(1);
        assert_eq!(
            bundle.verify_quorum(
                None,
                &host_public_key,
                &[untrusted_witness.verifying_key().to_bytes()],
                1,
            ),
            Err(OperationJournalCheckpointError::UntrustedWitness)
        );
        assert_eq!(
            bundle.verify_quorum(None, &host_public_key, &trusted, 0),
            Err(OperationJournalCheckpointError::ZeroWitnessQuorum)
        );
    }

    #[test]
    fn witness_timestamp_too_far_in_future_is_rejected() {
        let host = SigningKey::from_bytes(&[121; 32]);
        let host_public_key = host.verifying_key().to_bytes();
        let witness = SigningKey::from_bytes(&[122; 32]);
        let initial = checkpoint(&record_hashes(6), [13; 32], 801, &host, 4_000);
        let mut bundle =
            OperationJournalWitnessBundle::new(None, initial, None, &host_public_key).unwrap();
        bundle.sign_with(&witness, &host_public_key, 4_100).unwrap();
        assert_eq!(
            bundle.verify_quorum_with_freshness(
                None,
                &host_public_key,
                &[witness.verifying_key().to_bytes()],
                1,
                4_010,
                OperationJournalCheckpointFreshnessPolicy {
                    max_age_secs: None,
                    max_future_skew_secs: 5,
                },
            ),
            Err(OperationJournalCheckpointError::WitnessFromFuture)
        );
    }

    #[test]
    fn maximum_wal_size_keeps_consistency_proofs_within_the_bound() {
        let records = record_hashes(32_768);
        let old_size = 32_767_u64;
        let old_root = operation_wal_merkle_root(&records[..old_size as usize]);
        let new_root = operation_wal_merkle_root(&records);
        let proof = operation_wal_consistency_path(&records, old_size)
            .unwrap_or_else(|error| panic!("maximum-size proof generation failed: {error:?}"));
        assert!(proof.len() <= MAX_OPERATION_WAL_PROOF_NODES);
        assert!(verify_operation_wal_consistency_path(
            old_size,
            records.len() as u64,
            &old_root,
            &new_root,
            &proof,
        ));
    }
}
