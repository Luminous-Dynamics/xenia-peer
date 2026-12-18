// Copyright (c) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Append-only Merkle consistency proofs for durable operation-WAL anchors.
//!
//! This complements the journal-head witness protocol: a witness can retain
//! the Merkle root for its accepted WAL prefix and require a compact proof
//! when a successor checkpoint advances. The proof establishes that the old
//! committed leaves remain an exact prefix of the candidate tree.
//!
//! The tree shape follows Certificate Transparency's largest-power-of-two
//! split and consistency-proof construction, but uses Xenia-specific BLAKE3
//! domains. It is not RFC 9162 wire-compatible.
//!
//! A consistency proof establishes continuity only. It does not validate the
//! semantic correctness of newly appended WAL records, prove owner receipts,
//! or establish that external effects actually occurred. A deployed witness
//! must still authenticate the writer, atomically advance its retained
//! checkpoint, and apply its configured receipt-validation policy.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum consistency proof length for the current bounded operation WAL.
pub const MAX_OPERATION_WAL_MERKLE_PROOF_NODES: usize = 64;

/// Stable empty-tree root for operation-WAL record hashes.
pub fn operation_wal_merkle_empty_root() -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"XENIA-OPERATION-WAL-MERKLE-EMPTY-V1\0");
    *hasher.finalize().as_bytes()
}

/// Domain-separated leaf derived from one exact operation-WAL record hash.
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

/// Compute the Merkle root over ordered WAL record hashes.
pub fn operation_wal_merkle_root(record_hashes: &[[u8; 32]]) -> [u8; 32] {
    match record_hashes.len() {
        0 => operation_wal_merkle_empty_root(),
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
        0 => operation_wal_merkle_empty_root(),
        1 => leaf_hashes[0],
        count => {
            let split = largest_power_of_two_less_than(count);
            let left = merkle_root_from_leaf_hashes(&leaf_hashes[..split]);
            let right = merkle_root_from_leaf_hashes(&leaf_hashes[split..]);
            merkle_node_hash(&left, &right)
        }
    }
}

fn merkle_subproof(
    old_size: usize,
    new_leaf_hashes: &[[u8; 32]],
    include_old_root: bool,
    proof: &mut Vec<[u8; 32]>,
) -> Result<(), OperationWalMerkleProofError> {
    let new_size = new_leaf_hashes.len();
    if old_size == 0 || old_size > new_size {
        return Err(OperationWalMerkleProofError::InvalidSize);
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

/// Compact append-only proof from one exact WAL prefix to a candidate WAL head.
///
/// previous_sequence is the number of leaves in the retained checkpoint.
/// A value of zero represents the canonical empty-tree genesis checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationWalMerkleConsistencyProof {
    /// Number of records committed by the previous checkpoint.
    pub previous_sequence: u64,
    /// Number of records committed by the candidate checkpoint.
    pub candidate_sequence: u64,
    /// Minimal CT-style consistency path.
    pub nodes: Vec<[u8; 32]>,
}

impl OperationWalMerkleConsistencyProof {
    /// Construct a consistency proof from the ordered WAL record hashes.
    pub fn create(
        record_hashes: &[[u8; 32]],
        previous_sequence: u64,
    ) -> Result<Self, OperationWalMerkleProofError> {
        let candidate_sequence = u64::try_from(record_hashes.len())
            .map_err(|_| OperationWalMerkleProofError::InvalidSize)?;
        if previous_sequence > candidate_sequence {
            return Err(OperationWalMerkleProofError::InvalidSize);
        }
        let nodes = if previous_sequence == 0 || previous_sequence == candidate_sequence {
            Vec::new()
        } else {
            let leaves = record_hashes
                .iter()
                .map(operation_wal_merkle_leaf)
                .collect::<Vec<_>>();
            let old_size = usize::try_from(previous_sequence)
                .map_err(|_| OperationWalMerkleProofError::InvalidSize)?;
            let mut nodes = Vec::new();
            merkle_subproof(old_size, &leaves, true, &mut nodes)?;
            if nodes.len() > MAX_OPERATION_WAL_MERKLE_PROOF_NODES {
                return Err(OperationWalMerkleProofError::ProofTooLarge {
                    count: nodes.len(),
                    maximum: MAX_OPERATION_WAL_MERKLE_PROOF_NODES,
                });
            }
            nodes
        };
        Ok(Self {
            previous_sequence,
            candidate_sequence,
            nodes,
        })
    }

    /// Verify the exact old/candidate tree sizes and roots.
    pub fn verify(
        &self,
        previous_root: &[u8; 32],
        candidate_root: &[u8; 32],
    ) -> Result<(), OperationWalMerkleProofError> {
        if self.nodes.len() > MAX_OPERATION_WAL_MERKLE_PROOF_NODES {
            return Err(OperationWalMerkleProofError::ProofTooLarge {
                count: self.nodes.len(),
                maximum: MAX_OPERATION_WAL_MERKLE_PROOF_NODES,
            });
        }
        if !verify_operation_wal_merkle_consistency(
            self.previous_sequence,
            self.candidate_sequence,
            previous_root,
            candidate_root,
            &self.nodes,
        ) {
            return Err(OperationWalMerkleProofError::InvalidConsistencyProof);
        }
        Ok(())
    }
}

/// Verify that the candidate Merkle tree has the exact previous tree as a prefix.
///
/// This proves append-only continuity of the committed record hashes. It does
/// not validate the semantics of any new suffix records.
pub fn verify_operation_wal_merkle_consistency(
    previous_sequence: u64,
    candidate_sequence: u64,
    previous_root: &[u8; 32],
    candidate_root: &[u8; 32],
    proof_nodes: &[[u8; 32]],
) -> bool {
    if previous_sequence > candidate_sequence
        || proof_nodes.len() > MAX_OPERATION_WAL_MERKLE_PROOF_NODES
    {
        return false;
    }
    if previous_sequence == 0 {
        return proof_nodes.is_empty()
            && *previous_root == operation_wal_merkle_empty_root()
            && (candidate_sequence != 0
                || *candidate_root == operation_wal_merkle_empty_root());
    }
    if previous_sequence == candidate_sequence {
        return proof_nodes.is_empty() && previous_root == candidate_root;
    }

    let Ok(mut old_index) = usize::try_from(previous_sequence - 1) else {
        return false;
    };
    let Ok(mut new_index) = usize::try_from(candidate_sequence - 1) else {
        return false;
    };
    while (old_index & 1) == 1 {
        old_index >>= 1;
        new_index >>= 1;
    }

    let (mut old_hash, mut new_hash, mut proof_index) = if old_index == 0 {
        (*previous_root, *previous_root, 0)
    } else {
        let Some(first) = proof_nodes.first() else {
            return false;
        };
        (*first, *first, 1)
    };

    while proof_index < proof_nodes.len() {
        if new_index == 0 {
            return false;
        }
        let node = &proof_nodes[proof_index];
        if (old_index & 1) == 1 || old_index == new_index {
            old_hash = merkle_node_hash(node, &old_hash);
            new_hash = merkle_node_hash(node, &new_hash);
            while old_index != 0 && (old_index & 1) == 0 {
                old_index >>= 1;
                new_index >>= 1;
            }
        } else {
            new_hash = merkle_node_hash(&new_hash, node);
        }
        old_index >>= 1;
        new_index >>= 1;
        proof_index += 1;
    }
    new_index == 0 && old_hash == *previous_root && new_hash == *candidate_root
}

/// Errors from operation-WAL Merkle consistency proof construction or verification.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum OperationWalMerkleProofError {
    /// Previous and candidate tree sizes are inconsistent or not representable.
    #[error("operation WAL Merkle proof sizes are invalid")]
    InvalidSize,
    /// A proof exceeds the explicit node bound.
    #[error("operation WAL Merkle proof has {count} nodes; maximum is {maximum}")]
    ProofTooLarge {
        /// Actual proof node count.
        count: usize,
        /// Maximum accepted proof node count.
        maximum: usize,
    },
    /// The nodes do not prove the exact previous prefix in the candidate root.
    #[error("operation WAL Merkle consistency proof is invalid")]
    InvalidConsistencyProof,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_hashes(count: usize) -> Vec<[u8; 32]> {
        (0..count)
            .map(|index| {
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"XENIA-MERKLE-PROOF-TEST-RECORD-V1\0");
                hasher.update(&(index as u64).to_le_bytes());
                *hasher.finalize().as_bytes()
            })
            .collect()
    }

    #[test]
    fn consistency_proofs_cover_all_small_prefixes() {
        for candidate_size in 0..=96 {
            let records = record_hashes(candidate_size);
            let candidate_root = operation_wal_merkle_root(&records);
            for previous_size in 0..=candidate_size {
                let previous_root = operation_wal_merkle_root(&records[..previous_size]);
                let proof = OperationWalMerkleConsistencyProof::create(
                    &records,
                    previous_size as u64,
                )
                .unwrap();
                assert_eq!(proof.previous_sequence, previous_size as u64);
                assert_eq!(proof.candidate_sequence, candidate_size as u64);
                assert!(proof.verify(&previous_root, &candidate_root).is_ok());
                if !proof.nodes.is_empty() {
                    let mut altered = proof.clone();
                    altered.nodes[0][0] ^= 1;
                    assert_eq!(
                        altered.verify(&previous_root, &candidate_root),
                        Err(OperationWalMerkleProofError::InvalidConsistencyProof)
                    );
                }
            }
        }
    }

    #[test]
    fn malformed_sizes_roots_and_proof_lengths_fail_closed() {
        let records = record_hashes(37);
        let previous_root = operation_wal_merkle_root(&records[..13]);
        let candidate_root = operation_wal_merkle_root(&records);
        let proof = OperationWalMerkleConsistencyProof::create(&records, 13).unwrap();
        assert!(!verify_operation_wal_merkle_consistency(
            12,
            37,
            &previous_root,
            &candidate_root,
            &proof.nodes,
        ));
        assert!(!verify_operation_wal_merkle_consistency(
            13,
            36,
            &previous_root,
            &candidate_root,
            &proof.nodes,
        ));
        assert!(!verify_operation_wal_merkle_consistency(
            13,
            37,
            &previous_root,
            &[0x55; 32],
            &proof.nodes,
        ));
        let mut truncated = proof.nodes.clone();
        truncated.pop();
        assert!(!verify_operation_wal_merkle_consistency(
            13,
            37,
            &previous_root,
            &candidate_root,
            &truncated,
        ));
        let mut extra = proof.nodes.clone();
        extra.push([0xA5; 32]);
        assert!(!verify_operation_wal_merkle_consistency(
            13,
            37,
            &previous_root,
            &candidate_root,
            &extra,
        ));
        let oversized = vec![[7; 32]; MAX_OPERATION_WAL_MERKLE_PROOF_NODES + 1];
        assert!(!verify_operation_wal_merkle_consistency(
            13,
            37,
            &previous_root,
            &candidate_root,
            &oversized,
        ));
    }

    #[test]
    fn maximum_wal_size_stays_within_the_proof_bound() {
        let records = record_hashes(32_768);
        let previous_size = 32_767_u64;
        let previous_root = operation_wal_merkle_root(&records[..32_767]);
        let candidate_root = operation_wal_merkle_root(&records);
        let proof =
            OperationWalMerkleConsistencyProof::create(&records, previous_size).unwrap();
        assert!(proof.nodes.len() <= MAX_OPERATION_WAL_MERKLE_PROOF_NODES);
        proof.verify(&previous_root, &candidate_root).unwrap();
    }
}
