// Copyright (c) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Rollback-resistant checkpoint protocol for the durable operation WAL.
//!
//! A local unkeyed hash chain detects corruption of the retained prefix, but
//! cannot detect replacement with an older valid prefix. This module defines
//! an interface to an independent monotonic witness for the WAL head.
//!
//! The witness must live in a separate security/failure domain, such as a
//! remote witness service, HSM-backed monotonic store, or separately
//! administered service. A file beside the WAL is not an independent trust
//! anchor. Implementations must authenticate writers and provide durable,
//! atomic compare-and-swap generation updates.
//!
//! A newer local suffix is never auto-promoted merely because its local hash
//! chain is valid. The caller must independently verify its stage receipts
//! before requesting a checkpoint advance. This is essential: an unanchored
//! suffix can be rewritten by an actor who controls the WAL file.

#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::{Arc, Mutex};

use crate::operation_evidence::{
    OperationEventKind, OperationId, OperationSnapshot, OperationState,
};
use crate::operation_evidence_wal::{
    DurableOperationEvidenceJournal, DurableOperationJournalError,
    DurableOperationJournalHead,
};

/// A versioned checkpoint committed by an independent journal-head witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalHeadCheckpoint {
    /// Monotonically increasing witness generation.
    pub generation: u64,
    /// Payload-free WAL head accepted by the witness.
    pub head: DurableOperationJournalHead,
}

/// Errors returned by a journal-head witness implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalHeadWitnessError {
    /// Independent witness is unavailable; callers must fail closed.
    Unavailable,
    /// Another writer changed the checkpoint generation.
    CompareAndSwapConflict,
    /// The requested checkpoint violates the witness monotonicity contract.
    InvalidCheckpoint,
    /// Witness storage lock/state is poisoned.
    LockPoisoned,
}

/// Required interface for rollback-resistant journal-head storage.
///
/// A production implementation must provide durable atomic CAS semantics,
/// authenticate the writer, and store state outside the WAL's failure domain.
/// The memory implementation in tests is not a production trust anchor.
pub trait JournalHeadWitness: Send + Sync {
    /// Load the current checkpoint for one authenticated session.
    fn load(
        &self,
        session_fingerprint: [u8; 32],
    ) -> Result<Option<JournalHeadCheckpoint>, JournalHeadWitnessError>;

    /// Atomically replace the checkpoint if the stored generation matches.
    ///
    /// None means the session has never been initialized. A new session starts
    /// at generation 1; later updates increment the current generation by one.
    fn compare_and_swap(
        &self,
        session_fingerprint: [u8; 32],
        expected_generation: Option<u64>,
        next: JournalHeadCheckpoint,
    ) -> Result<JournalHeadCheckpoint, JournalHeadWitnessError>;
}

/// Result of comparing a recovered WAL head with its external checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalHeadVerification {
    /// The local recovered head exactly matches the trusted checkpoint.
    AlreadyAnchored,
    /// An empty new journal was initialized at the sequence-zero genesis head.
    InitializedEmptyJournal,
}

/// Receipt returned after an externally authorized checkpoint advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalHeadAdvanceReceipt {
    /// Previously trusted checkpoint.
    pub previous: JournalHeadCheckpoint,
    /// Newly trusted checkpoint.
    pub current: JournalHeadCheckpoint,
}

/// Rollback, fork, witness, or journal errors.
#[derive(Debug)]
pub enum JournalHeadAnchorError {
    /// The journal's retained history failed a structural/prefix check.
    Journal(DurableOperationJournalError),
    /// External checkpoint service failed or rejected an atomic update.
    Witness(JournalHeadWitnessError),
    /// A non-empty local WAL has no independently trusted checkpoint.
    MissingCheckpointForNonemptyJournal {
        /// Highest locally recovered WAL sequence.
        recovered_sequence: u64,
    },
    /// The local journal is older than the independent checkpoint.
    RollbackDetected {
        /// Sequence held by the witness.
        anchored_sequence: u64,
        /// Highest locally recovered sequence.
        recovered_sequence: u64,
    },
    /// The local WAL has a valid but unanchored suffix. Do not trust it until
    /// the caller independently verifies its receipts and advances the witness.
    UnanchoredSuffix {
        /// Highest sequence already accepted by the witness.
        anchored_sequence: u64,
        /// Highest locally recovered sequence.
        recovered_sequence: u64,
    },
    /// Operation sequence high-water would regress.
    OperationSequenceRegression,
    /// The witness generation counter is exhausted.
    GenerationExhausted,
    /// The requested operation has not reached a durable Attempted state.
    OperationNotAttempted {
        /// Canonical operation identity.
        operation_id: OperationId,
    },
    /// The anchored Attempted capability no longer matches the live journal.
    AttemptedCapabilityStale {
        /// Canonical operation identity.
        operation_id: OperationId,
    },
}

impl From<DurableOperationJournalError> for JournalHeadAnchorError {
    fn from(error: DurableOperationJournalError) -> Self {
        Self::Journal(error)
    }
}

impl From<JournalHeadWitnessError> for JournalHeadAnchorError {
    fn from(error: JournalHeadWitnessError) -> Self {
        Self::Witness(error)
    }
}

/// Opaque proof that a complete local WAL head was accepted by the
/// configured independent witness. This is a local capability value, not a
/// signed wire receipt; trust depends on the supplied JournalHeadWitness
/// implementation living in a genuinely separate security/failure domain.
#[derive(Debug)]
pub struct VerifiedJournalHeadAnchor {
    checkpoint: JournalHeadCheckpoint,
    journal_instance_id: [u8; 16],
}

impl VerifiedJournalHeadAnchor {
    /// The exact checkpoint accepted by the independent witness.
    pub fn checkpoint(&self) -> JournalHeadCheckpoint {
        self.checkpoint
    }

    /// Exact open journal writer that created this capability.
    pub(crate) fn journal_instance_id(&self) -> [u8; 16] {
        self.journal_instance_id
    }
}

/// Opaque, one-shot permission to cross an A3 effect-owner boundary.
///
/// It is minted only after the WAL contains a durable EffectAttempted event
/// and the independent witness has CAS-committed a head that includes it.
/// This proves the Attempted record is rollback-anchored; it does NOT prove
/// that the external effect has happened or committed.
#[derive(Debug)]
pub struct VerifiedAttemptedOperation {
    snapshot: OperationSnapshot,
    attempt_event_sequence: u64,
    attempt_event_hash: [u8; 32],
    attempt_evidence_digest: [u8; 32],
    checkpoint: JournalHeadCheckpoint,
    journal_instance_id: [u8; 16],
}

impl VerifiedAttemptedOperation {
    /// Exact canonical operation snapshot authorized by this capability.
    pub fn snapshot(&self) -> OperationSnapshot {
        self.snapshot
    }

    /// The exact Attempted event sequence and hash included by the checkpoint.
    pub fn attempt_event(&self) -> (u64, [u8; 32]) {
        (self.attempt_event_sequence, self.attempt_event_hash)
    }

    /// Digest of the payload-free Attempted-stage evidence.
    pub fn attempt_evidence_digest(&self) -> [u8; 32] {
        self.attempt_evidence_digest
    }

    /// The independent checkpoint whose prefix includes the Attempted event.
    pub fn checkpoint(&self) -> JournalHeadCheckpoint {
        self.checkpoint
    }

    /// Exact open WAL writer that minted this capability.
    pub(crate) fn journal_instance_id(&self) -> [u8; 16] {
        self.journal_instance_id
    }
}

/// Move-only capability handed to an A3 effect owner after the exact
/// Attempted record has been externally anchored and revalidated. The owner
/// adapter MUST accept this value by move and MUST NOT retain/replay it.
#[derive(Debug)]
pub struct A3EffectOwnerPermit {
    snapshot: OperationSnapshot,
    attempt_event_sequence: u64,
    attempt_event_hash: [u8; 32],
    attempt_evidence_digest: [u8; 32],
    checkpoint: JournalHeadCheckpoint,
    journal_instance_id: [u8; 16],
}

impl A3EffectOwnerPermit {
    /// The exact canonical WAL operation to be applied by the owner.
    pub fn snapshot(&self) -> OperationSnapshot {
        self.snapshot
    }

    /// The exact durable Attempted event bound into the permit.
    pub fn attempt_event(&self) -> (u64, [u8; 32]) {
        (self.attempt_event_sequence, self.attempt_event_hash)
    }

    /// The witness generation accepted before this permit was minted.
    pub fn witness_generation(&self) -> u64 {
        self.checkpoint.generation
    }

    /// The complete checkpoint that includes the Attempted event.
    pub fn checkpoint(&self) -> JournalHeadCheckpoint {
        self.checkpoint
    }

    /// Exact open WAL writer that authorized the owner invocation.
    pub(crate) fn journal_instance_id(&self) -> [u8; 16] {
        self.journal_instance_id
    }
}

/// Effect-owner adapter boundary for A3 operations.
///
/// Implementations receive the permit by value, MUST use the canonical
/// OperationId as their durable idempotency key, and MUST return an
/// owner-issued receipt. Critically, the adapter MUST compare the permit's
/// exact authority epoch with the current authority/revocation state at the
/// owner's local linearization point and serialize that check with the
/// protected commit API. A separate preflight epoch check is insufficient:
/// revocation may win between preflight and commit. This witness capability
/// proves Attempted-prefix continuity; it is not a revocation lock.
///
/// A transport acknowledgement or this trait's local return is not
/// automatically an independent application-observation proof.
pub trait A3EffectOwner {
    /// Owner-issued payload-free receipt type.
    type Receipt;
    /// Owner API error type.
    type Error;

    /// Invoke the actual protected effect once, consuming its move-only permit.
    fn invoke_once(
        &mut self,
        permit: A3EffectOwnerPermit,
    ) -> Result<Self::Receipt, Self::Error>;
}

/// Error boundary for an A3 owner invocation.
#[derive(Debug)]
pub enum A3EffectInvocationError<E> {
    /// The anchored Attempted capability failed validation.
    Anchor(JournalHeadAnchorError),
    /// The actual effect owner returned an error. Unless the owner proves
    /// NotCommitted, the caller must persist UNKNOWN and never auto-retry.
    Owner(E),
}

/// Revalidate and consume an anchored Attempted capability immediately before
/// invoking the A3 effect owner. The closure boundary is deliberately narrow:
/// no transport await or unrelated work should occur between validation and
/// the owner's actual commit API.
pub fn invoke_a3_effect_once<W, O>(
    journal: &DurableOperationEvidenceJournal,
    witness: &W,
    capability: VerifiedAttemptedOperation,
    owner: &mut O,
) -> Result<O::Receipt, A3EffectInvocationError<O::Error>>
where
    W: JournalHeadWitness,
    O: A3EffectOwner,
{
    validate_attempted_operation(journal, witness, &capability)
        .map_err(A3EffectInvocationError::Anchor)?;
    let permit = A3EffectOwnerPermit {
        snapshot: capability.snapshot,
        attempt_event_sequence: capability.attempt_event_sequence,
        attempt_event_hash: capability.attempt_event_hash,
        attempt_evidence_digest: capability.attempt_evidence_digest,
        checkpoint: capability.checkpoint,
        journal_instance_id: capability.journal_instance_id,
    };
    owner.invoke_once(permit).map_err(A3EffectInvocationError::Owner)
}

/// Verify a local journal against its independent checkpoint.
///
/// A first-use journal may be initialized automatically only while empty. A
/// non-empty journal without a checkpoint requires explicit administrative
/// bootstrap; this function never trusts an existing local file by itself.
/// A newer local suffix is reported as unanchored rather than silently accepted.
pub fn verify_journal_head<W: JournalHeadWitness>(
    journal: &DurableOperationEvidenceJournal,
    witness: &W,
) -> Result<(JournalHeadVerification, JournalHeadCheckpoint), JournalHeadAnchorError> {
    if !journal.verify_operation_chain() {
        return Err(JournalHeadAnchorError::Journal(
            DurableOperationJournalError::ReplayDivergence,
        ));
    }
    let candidate = journal.head_candidate();
    let existing = witness.load(candidate.session_fingerprint)?;
    match existing {
        None => {
            if candidate.journal_sequence != 0
                || candidate.wal_chain_digest != [0; 32]
                || candidate.last_operation_sequence.is_some()
            {
                return Err(
                    JournalHeadAnchorError::MissingCheckpointForNonemptyJournal {
                        recovered_sequence: candidate.journal_sequence,
                    },
                );
            }
            let checkpoint = JournalHeadCheckpoint {
                generation: 1,
                head: candidate,
            };
            let stored = witness.compare_and_swap(
                candidate.session_fingerprint,
                None,
                checkpoint,
            )?;
            Ok((JournalHeadVerification::InitializedEmptyJournal, stored))
        }
        Some(checkpoint) => {
            if checkpoint.head.session_fingerprint != candidate.session_fingerprint {
                return Err(JournalHeadAnchorError::Journal(
                    DurableOperationJournalError::SessionFingerprintMismatch,
                ));
            }
            if checkpoint.head.clock_domain != candidate.clock_domain {
                return Err(JournalHeadAnchorError::Journal(
                    DurableOperationJournalError::ClockDomainMismatch,
                ));
            }
            if candidate.journal_sequence < checkpoint.head.journal_sequence {
                return Err(JournalHeadAnchorError::RollbackDetected {
                    anchored_sequence: checkpoint.head.journal_sequence,
                    recovered_sequence: candidate.journal_sequence,
                });
            }
            journal.verify_anchor_prefix(&checkpoint.head)?;
            if candidate == checkpoint.head {
                return Ok((JournalHeadVerification::AlreadyAnchored, checkpoint));
            }
            if candidate.journal_sequence > checkpoint.head.journal_sequence {
                return Err(JournalHeadAnchorError::UnanchoredSuffix {
                    anchored_sequence: checkpoint.head.journal_sequence,
                    recovered_sequence: candidate.journal_sequence,
                });
            }
            Err(JournalHeadAnchorError::Journal(
                DurableOperationJournalError::JournalAnchorPrefixMismatch {
                    sequence: checkpoint.head.journal_sequence,
                },
            ))
        }
    }
}

/// Verify a recovered journal head and return an opaque capability for
/// constructing the one production gate associated with this journal open.
///
/// A missing witness may initialize only an empty genesis WAL. A valid local
/// suffix that is not yet checkpointed is rejected.
pub fn verify_journal_head_capability<W: JournalHeadWitness>(
    journal: &DurableOperationEvidenceJournal,
    witness: &W,
) -> Result<VerifiedJournalHeadAnchor, JournalHeadAnchorError> {
    let (_, checkpoint) = verify_journal_head(journal, witness)?;
    if checkpoint.head != journal.head_candidate() {
        return Err(JournalHeadAnchorError::UnanchoredSuffix {
            anchored_sequence: checkpoint.head.journal_sequence,
            recovered_sequence: journal.head_candidate().journal_sequence,
        });
    }
    Ok(VerifiedJournalHeadAnchor {
        checkpoint,
        journal_instance_id: journal.journal_instance_id(),
    })
}

/// Append the current WAL head containing one exact Attempted event to the
/// independent witness using monotonic CAS, then mint a one-shot capability for
/// the effect-owner boundary. The caller must durably sync `mark_attempted()`
/// before invoking this function.
///
/// Unlike `advance_checkpoint_after_external_verification`, this operation
/// does not claim an owner receipt exists: it anchors only the fact that the
/// local Attempted record is now part of the independently accepted journal
/// prefix. The external effect still has to return a separate owner receipt.
pub fn anchor_attempted_operation<W: JournalHeadWitness>(
    journal: &mut DurableOperationEvidenceJournal,
    witness: &W,
    expected_generation: u64,
    operation_id: OperationId,
) -> Result<VerifiedAttemptedOperation, JournalHeadAnchorError> {
    if !journal.verify_operation_chain() {
        return Err(JournalHeadAnchorError::Journal(
            DurableOperationJournalError::ReplayDivergence,
        ));
    }
    let journal_instance_id = journal.journal_instance_id();
    if journal.anchored_attempt_capability_reserved(operation_id) {
        return Err(JournalHeadAnchorError::Journal(
            DurableOperationJournalError::AttemptedCapabilityConsumed,
        ));
    }

    let snapshot = journal.snapshot(operation_id)?;
    if snapshot.state != OperationState::Attempted {
        return Err(JournalHeadAnchorError::OperationNotAttempted { operation_id });
    }
    let (
        attempt_event_sequence,
        attempt_event_hash,
        attempt_evidence_digest,
    ) = {
        let event = journal
            .events()
            .iter()
            .rev()
            .find(|event| {
                event.operation_id == operation_id
                    && event.kind == OperationEventKind::EffectAttempted
            })
            .ok_or(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id })?;
        if event.operation_sequence != snapshot.operation_sequence
            || event.context_digest != snapshot.context.digest()
        {
            return Err(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id });
        }
        (event.event_sequence, event.event_hash, event.evidence_digest)
    };

    let candidate = journal.head_candidate();
    let previous = witness
        .load(candidate.session_fingerprint)?
        .ok_or(JournalHeadAnchorError::MissingCheckpointForNonemptyJournal {
            recovered_sequence: candidate.journal_sequence,
        })?;
    if previous.generation != expected_generation {
        return Err(JournalHeadAnchorError::Witness(
            JournalHeadWitnessError::CompareAndSwapConflict,
        ));
    }
    journal.verify_anchor_prefix(&previous.head)?;
    if candidate.journal_sequence <= previous.head.journal_sequence {
        return Err(JournalHeadAnchorError::UnanchoredSuffix {
            anchored_sequence: previous.head.journal_sequence,
            recovered_sequence: candidate.journal_sequence,
        });
    }
    match (
        previous.head.last_operation_sequence,
        candidate.last_operation_sequence,
    ) {
        (Some(old), Some(new)) if new < old => {
            return Err(JournalHeadAnchorError::OperationSequenceRegression);
        }
        (Some(_), None) => {
            return Err(JournalHeadAnchorError::OperationSequenceRegression);
        }
        _ => {}
    }

    let generation = previous
        .generation
        .checked_add(1)
        .ok_or(JournalHeadAnchorError::GenerationExhausted)?;
    let next = JournalHeadCheckpoint {
        generation,
        head: candidate,
    };
    let anchored = witness.compare_and_swap(
        candidate.session_fingerprint,
        Some(previous.generation),
        next,
    )?;
    if anchored != next {
        return Err(JournalHeadAnchorError::Witness(
            JournalHeadWitnessError::InvalidCheckpoint,
        ));
    }

    journal.reserve_anchored_attempt_capability(operation_id)?;
    Ok(VerifiedAttemptedOperation {
        snapshot,
        attempt_event_sequence,
        attempt_event_hash,
        attempt_evidence_digest,
        checkpoint: anchored,
        journal_instance_id,
    })
}

/// Revalidate an A3 capability immediately before the effect-owner gate
/// consumes it. Later unrelated WAL appends are accepted only if they extend
/// the exact witness-anchored prefix. The target operation must still be in
/// Attempted state and the original Attempted event must be unchanged.
pub fn validate_attempted_operation<W: JournalHeadWitness>(
    journal: &DurableOperationEvidenceJournal,
    witness: &W,
    capability: &VerifiedAttemptedOperation,
) -> Result<(), JournalHeadAnchorError> {
    let operation_id = capability.snapshot.operation_id;
    if !journal.verify_operation_chain()
        || journal.journal_instance_id() != capability.journal_instance_id
        || !journal.anchored_attempt_capability_reserved(operation_id)
    {
        return Err(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id });
    }
    journal.verify_anchor_prefix(&capability.checkpoint.head)?;
    let current_witness = witness
        .load(capability.snapshot.context.session_fingerprint)?
        .ok_or(JournalHeadAnchorError::MissingCheckpointForNonemptyJournal {
            recovered_sequence: journal.journal_sequence(),
        })?;
    if current_witness.generation < capability.checkpoint.generation
        || current_witness.head.journal_sequence < capability.checkpoint.head.journal_sequence
        || (current_witness.generation == capability.checkpoint.generation
            && current_witness != capability.checkpoint)
    {
        return Err(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id });
    }
    journal.verify_anchor_prefix(&current_witness.head)?;
    let current = journal.snapshot(operation_id)?;
    if current != capability.snapshot || current.state != OperationState::Attempted {
        return Err(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id });
    }
    let attempt_event = journal
        .events()
        .iter()
        .find(|event| {
            event.operation_id == operation_id && event.kind == OperationEventKind::EffectAttempted
        })
        .ok_or(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id })?;
    if attempt_event.event_sequence != capability.attempt_event_sequence
        || attempt_event.event_hash != capability.attempt_event_hash
        || attempt_event.evidence_digest != capability.attempt_evidence_digest
        || attempt_event.context_digest != current.context.digest()
    {
        return Err(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id });
    }
    Ok(())
}

/// Advance the independent witness after the caller has separately verified
/// every new stage/owner receipt in the local suffix.
///
/// This proves that the local suffix extends the exact previous checkpoint and
/// that sequence values do not regress. It does not claim that a local BLAKE3
/// digest proves the truth of external effects; the caller's evidence verifier
/// and the witness's authentication policy must establish that before invoking
/// this method.
pub fn advance_checkpoint_after_external_verification<W: JournalHeadWitness>(
    journal: &DurableOperationEvidenceJournal,
    witness: &W,
    expected_generation: u64,
) -> Result<JournalHeadAdvanceReceipt, JournalHeadAnchorError> {
    if !journal.verify_operation_chain() {
        return Err(JournalHeadAnchorError::Journal(
            DurableOperationJournalError::ReplayDivergence,
        ));
    }
    let candidate = journal.head_candidate();
    let previous = witness
        .load(candidate.session_fingerprint)?
        .ok_or(JournalHeadAnchorError::MissingCheckpointForNonemptyJournal {
            recovered_sequence: candidate.journal_sequence,
        })?;
    if previous.generation != expected_generation {
        return Err(JournalHeadAnchorError::Witness(
            JournalHeadWitnessError::CompareAndSwapConflict,
        ));
    }
    journal.verify_anchor_prefix(&previous.head)?;
    if candidate.journal_sequence <= previous.head.journal_sequence {
        return Err(JournalHeadAnchorError::UnanchoredSuffix {
            anchored_sequence: previous.head.journal_sequence,
            recovered_sequence: candidate.journal_sequence,
        });
    }
    match (
        previous.head.last_operation_sequence,
        candidate.last_operation_sequence,
    ) {
        (Some(old), Some(new)) if new < old => {
            return Err(JournalHeadAnchorError::OperationSequenceRegression);
        }
        (Some(_), None) => {
            return Err(JournalHeadAnchorError::OperationSequenceRegression);
        }
        _ => {}
    }
    let generation = previous
        .generation
        .checked_add(1)
        .ok_or(JournalHeadAnchorError::GenerationExhausted)?;
    let next = JournalHeadCheckpoint {
        generation,
        head: candidate,
    };
    let current = witness.compare_and_swap(
        candidate.session_fingerprint,
        Some(previous.generation),
        next,
    )?;
    Ok(JournalHeadAdvanceReceipt { previous, current })
}

/// Test-only in-memory witness for exercising journal-head CAS transitions.
#[cfg(test)]
#[derive(Clone, Default)]
pub struct MemoryJournalHeadWitness {
    checkpoints: Arc<Mutex<HashMap<[u8; 32], JournalHeadCheckpoint>>>,
}

#[cfg(test)]
impl JournalHeadWitness for MemoryJournalHeadWitness {
    fn load(
        &self,
        session_fingerprint: [u8; 32],
    ) -> Result<Option<JournalHeadCheckpoint>, JournalHeadWitnessError> {
        self.checkpoints
            .lock()
            .map(|state| state.get(&session_fingerprint).copied())
            .map_err(|_| JournalHeadWitnessError::LockPoisoned)
    }

    fn compare_and_swap(
        &self,
        session_fingerprint: [u8; 32],
        expected_generation: Option<u64>,
        next: JournalHeadCheckpoint,
    ) -> Result<JournalHeadCheckpoint, JournalHeadWitnessError> {
        if next.head.session_fingerprint != session_fingerprint {
            return Err(JournalHeadWitnessError::InvalidCheckpoint);
        }
        let mut state = self
            .checkpoints
            .lock()
            .map_err(|_| JournalHeadWitnessError::LockPoisoned)?;
        let current = state.get(&session_fingerprint).copied();
        match (expected_generation, current) {
            (None, None)
                if next.generation == 1
                    && next.head.journal_sequence == 0
                    && next.head.wal_chain_digest == [0; 32]
                    && next.head.last_operation_sequence.is_none() => {}
            (Some(expected), Some(existing)) if existing.generation == expected => {
                if Some(next.generation) != expected.checked_add(1)
                    || next.head.clock_domain != existing.head.clock_domain
                    || next.head.journal_sequence <= existing.head.journal_sequence
                {
                    return Err(JournalHeadWitnessError::InvalidCheckpoint);
                }
                match (
                    existing.head.last_operation_sequence,
                    next.head.last_operation_sequence,
                ) {
                    (Some(old), Some(new)) if new < old => {
                        return Err(JournalHeadWitnessError::InvalidCheckpoint);
                    }
                    (Some(_), None) => return Err(JournalHeadWitnessError::InvalidCheckpoint),
                    _ => {}
                }
            }
            _ => return Err(JournalHeadWitnessError::CompareAndSwapConflict),
        }
        state.insert(session_fingerprint, next);
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m1_session::M1Permission;
    use crate::operation_evidence::{OperationContext, OperationDirection, OperationId};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    fn test_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "xenia-journal-head-anchor-{}-{}.wal",
            std::process::id(),
            NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn context(session: [u8; 32], id: u8) -> OperationContext {
        OperationContext {
            session_fingerprint: session,
            lane: M1Permission::StreamFrame,
            direction: OperationDirection::HostToViewer,
            resource_digest: [id.wrapping_add(1); 32],
            consent_reference_digest: [2; 32],
            policy_digest: [3; 32],
            authority_commitment_digest: None,
            authority_epoch: Some(7),
        }
    }

    fn remove_journal(path: &Path) {
        let _ = fs::remove_file(path);
    }

    #[test]
    fn empty_journal_initializes_genesis_checkpoint_only() {
        let path = test_path();
        let session = [1; 32];
        let journal = DurableOperationEvidenceJournal::open(&path, session, 17)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        let (status, checkpoint) = verify_journal_head(&journal, &witness)
            .unwrap_or_else(|error| panic!("anchor init failed: {error:?}"));
        assert_eq!(status, JournalHeadVerification::InitializedEmptyJournal);
        assert_eq!(checkpoint.generation, 1);
        assert_eq!(checkpoint.head.journal_sequence, 0);
        assert_eq!(checkpoint.head.wal_chain_digest, [0; 32]);
        assert_eq!(checkpoint.head.last_operation_sequence, None);
        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn nonempty_unanchored_journal_is_not_silently_trusted() {
        let path = test_path();
        let session = [2; 32];
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 18)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        journal
            .admit(OperationId([1; 16]), 1, context(session, 1), 1, [4; 32])
            .unwrap_or_else(|error| panic!("admission failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        assert!(matches!(
            verify_journal_head(&journal, &witness),
            Err(JournalHeadAnchorError::MissingCheckpointForNonemptyJournal {
                recovered_sequence: 1
            })
        ));
        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn verified_suffix_requires_explicit_checkpoint_advance() {
        let path = test_path();
        let session = [3; 32];
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 19)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        let (_, genesis) = verify_journal_head(&journal, &witness)
            .unwrap_or_else(|error| panic!("genesis anchor failed: {error:?}"));
        journal
            .admit(OperationId([2; 16]), 1, context(session, 2), 1, [5; 32])
            .unwrap_or_else(|error| panic!("admission failed: {error:?}"));
        assert!(matches!(
            verify_journal_head(&journal, &witness),
            Err(JournalHeadAnchorError::UnanchoredSuffix {
                anchored_sequence: 0,
                recovered_sequence: 1
            })
        ));
        let advanced = advance_checkpoint_after_external_verification(
            &journal,
            &witness,
            genesis.generation,
        )
        .unwrap_or_else(|error| panic!("checkpoint advance failed: {error:?}"));
        assert_eq!(advanced.current.generation, 2);
        assert_eq!(advanced.current.head, journal.head_candidate());
        let (status, current) = verify_journal_head(&journal, &witness)
            .unwrap_or_else(|error| panic!("verification failed: {error:?}"));
        assert_eq!(status, JournalHeadVerification::AlreadyAnchored);
        assert_eq!(current, advanced.current);
        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn a3_attempt_capability_cannot_cross_identical_wal_writer_instances() {
        let path_one = test_path();
        let path_two = test_path();
        let session = [0xB7; 32];
        let operation_id = OperationId([0x71; 16]);
        let context = context(session, 0x71);
        let mut first = DurableOperationEvidenceJournal::open(&path_one, session, 31)
            .unwrap_or_else(|error| panic!("first WAL open failed: {error:?}"));
        let mut second = DurableOperationEvidenceJournal::open(&path_two, session, 31)
            .unwrap_or_else(|error| panic!("second WAL open failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        let (_, genesis) = verify_journal_head(&first, &witness).unwrap();

        for journal in [&mut first, &mut second] {
            journal.admit(operation_id, 1, context, 1, [0x72; 32]).unwrap();
            journal.mark_attempted(operation_id, 2, [0x73; 32]).unwrap();
        }

        // The records are byte-for-byte deterministic and the prefix heads
        // match, but their open-writer instance identities are distinct.
        assert_eq!(first.head_candidate(), second.head_candidate());
        assert_ne!(first.journal_instance_id(), second.journal_instance_id());

        let capability = anchor_attempted_operation(
            &mut first,
            &witness,
            genesis.generation,
            operation_id,
        )
        .unwrap();

        assert!(matches!(
            validate_attempted_operation(&second, &witness, &capability),
            Err(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id: id })
                if id == operation_id
        ));
        assert!(validate_attempted_operation(&first, &witness, &capability).is_ok());

        drop(first);
        drop(second);
        remove_journal(&path_one);
        remove_journal(&path_two);
    }

    #[test]
    fn a3_owner_is_invoked_only_with_a_live_witness_anchored_attempt() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingOwner {
            calls: AtomicUsize,
        }

        impl A3EffectOwner for CountingOwner {
            type Receipt = (OperationId, u64);
            type Error = ();

            fn invoke_once(
                &mut self,
                permit: A3EffectOwnerPermit,
            ) -> Result<Self::Receipt, Self::Error> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok((
                    permit.snapshot().operation_id,
                    permit.witness_generation(),
                ))
            }
        }

        let path = test_path();
        let session = [0xA0; 32];
        let operation_id = OperationId([0x70; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 30)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &witness).unwrap();
        journal
            .admit(operation_id, 1, context(session, 0x70), 1, [0x80; 32])
            .unwrap();
        journal.mark_attempted(operation_id, 2, [0x81; 32]).unwrap();
        let attempted = anchor_attempted_operation(
            &mut journal,
            &witness,
            genesis.checkpoint().generation,
            operation_id,
        )
        .unwrap();

        let mut owner = CountingOwner {
            calls: AtomicUsize::new(0),
        };
        let receipt = invoke_a3_effect_once(&journal, &witness, attempted, &mut owner).unwrap();

        assert_eq!(receipt.0, operation_id);
        assert_eq!(receipt.1, 2);
        assert_eq!(owner.calls.load(Ordering::SeqCst), 1);

        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn a3_owner_must_reject_revocation_that_wins_after_attempt_anchor() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug, PartialEq, Eq)]
        enum OwnerError {
            StaleAuthority,
        }

        struct EpochFencedOwner {
            current_authority_epoch: u64,
            committed_calls: AtomicUsize,
        }

        impl A3EffectOwner for EpochFencedOwner {
            type Receipt = OperationId;
            type Error = OwnerError;

            fn invoke_once(
                &mut self,
                permit: A3EffectOwnerPermit,
            ) -> Result<Self::Receipt, Self::Error> {
                let expected_epoch = permit
                    .snapshot()
                    .context
                    .authority_epoch
                    .ok_or(OwnerError::StaleAuthority)?;
                if expected_epoch != self.current_authority_epoch {
                    return Err(OwnerError::StaleAuthority);
                }
                // This increment stands for the owner API's commit linearization
                // point, protected by the same authority/revocation fence.
                self.committed_calls.fetch_add(1, Ordering::SeqCst);
                Ok(permit.snapshot().operation_id)
            }
        }

        let path = test_path();
        let session = [0xA9; 32];
        let operation_id = OperationId([0x7B; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 39).unwrap();
        let witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &witness).unwrap();
        journal
            .admit(operation_id, 1, context(session, 0x7B), 1, [0x94; 32])
            .unwrap();
        journal.mark_attempted(operation_id, 2, [0x95; 32]).unwrap();
        let attempted = anchor_attempted_operation(
            &mut journal,
            &witness,
            genesis.checkpoint().generation,
            operation_id,
        )
        .unwrap();

        // Revocation advances the active authority epoch after Attempted was
        // externally anchored but before the local owner commit point.
        let mut owner = EpochFencedOwner {
            current_authority_epoch: 8,
            committed_calls: AtomicUsize::new(0),
        };
        assert!(matches!(
            invoke_a3_effect_once(&journal, &witness, attempted, &mut owner),
            Err(A3EffectInvocationError::Owner(OwnerError::StaleAuthority))
        ));
        assert_eq!(owner.committed_calls.load(Ordering::SeqCst), 0);

        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn a3_owner_is_not_invoked_if_live_witness_disappears_after_minting() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingOwner {
            calls: AtomicUsize,
        }

        impl A3EffectOwner for CountingOwner {
            type Receipt = ();
            type Error = ();

            fn invoke_once(
                &mut self,
                _permit: A3EffectOwnerPermit,
            ) -> Result<Self::Receipt, Self::Error> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        struct Unavailable;
        impl JournalHeadWitness for Unavailable {
            fn load(
                &self,
                _session_fingerprint: [u8; 32],
            ) -> Result<Option<JournalHeadCheckpoint>, JournalHeadWitnessError> {
                Err(JournalHeadWitnessError::Unavailable)
            }

            fn compare_and_swap(
                &self,
                _session_fingerprint: [u8; 32],
                _expected_generation: Option<u64>,
                _next: JournalHeadCheckpoint,
            ) -> Result<JournalHeadCheckpoint, JournalHeadWitnessError> {
                Err(JournalHeadWitnessError::Unavailable)
            }
        }

        let path = test_path();
        let session = [0xA5; 32];
        let operation_id = OperationId([0x75; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 35).unwrap();
        let witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &witness).unwrap();
        journal
            .admit(operation_id, 1, context(session, 0x75), 1, [0x8A; 32])
            .unwrap();
        journal.mark_attempted(operation_id, 2, [0x8B; 32]).unwrap();
        let attempted = anchor_attempted_operation(
            &mut journal,
            &witness,
            genesis.checkpoint().generation,
            operation_id,
        )
        .unwrap();

        let mut owner = CountingOwner {
            calls: AtomicUsize::new(0),
        };
        assert!(matches!(
            invoke_a3_effect_once(&journal, &Unavailable, attempted, &mut owner),
            Err(A3EffectInvocationError::Anchor(
                JournalHeadAnchorError::Witness(JournalHeadWitnessError::Unavailable)
            ))
        ));
        assert_eq!(owner.calls.load(Ordering::SeqCst), 0);

        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn interrupted_anchored_attempt_recovers_unknown_and_cannot_be_reissued() {
        let path = test_path();
        let session = [0xA8; 32];
        let operation_id = OperationId([0x7A; 16]);
        let witness = MemoryJournalHeadWitness::default();
        {
            let mut journal = DurableOperationEvidenceJournal::open(&path, session, 38).unwrap();
            let genesis = verify_journal_head_capability(&journal, &witness).unwrap();
            journal
                .admit(operation_id, 1, context(session, 0x7A), 1, [0x92; 32])
                .unwrap();
            journal.mark_attempted(operation_id, 2, [0x93; 32]).unwrap();
            let _attempted = anchor_attempted_operation(
                &mut journal,
                &witness,
                genesis.checkpoint().generation,
                operation_id,
            )
            .unwrap();
            // Simulated crash before the owner receipt is durably recorded.
        }

        let mut reopened =
            DurableOperationEvidenceJournal::open(&path, session, 38).unwrap();
        assert_eq!(
            reopened.snapshot(operation_id).unwrap().state,
            OperationState::Unknown
        );
        assert!(matches!(
            anchor_attempted_operation(&mut reopened, &witness, 2, operation_id),
            Err(JournalHeadAnchorError::OperationNotAttempted { operation_id: id })
                if id == operation_id
        ));
        assert!(matches!(
            verify_journal_head_capability(&reopened, &witness),
            Err(JournalHeadAnchorError::UnanchoredSuffix { .. })
        ));

        drop(reopened);
        remove_journal(&path);
    }

    #[test]
    fn attempted_capability_requires_external_witness_checkpoint() {
        let path = test_path();
        let session = [0xA1; 32];
        let operation_id = OperationId([0x71; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 31)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &witness)
            .unwrap_or_else(|error| panic!("genesis capability failed: {error:?}"));

        journal
            .admit(operation_id, 1, context(session, 0x71), 1, [0x81; 32])
            .unwrap_or_else(|error| panic!("admission failed: {error:?}"));
        journal
            .mark_attempted(operation_id, 2, [0x82; 32])
            .unwrap_or_else(|error| panic!("attempt append failed: {error:?}"));

        assert!(matches!(
            verify_journal_head_capability(&journal, &witness),
            Err(JournalHeadAnchorError::UnanchoredSuffix { .. })
        ));

        let attempted = anchor_attempted_operation(
            &mut journal,
            &witness,
            genesis.checkpoint().generation,
            operation_id,
        )
        .unwrap_or_else(|error| panic!("attempt anchor failed: {error:?}"));

        assert_eq!(attempted.snapshot().operation_id, operation_id);
        assert_eq!(attempted.snapshot().state, OperationState::Attempted);
        assert_eq!(attempted.checkpoint().head, journal.head_candidate());
        assert!(validate_attempted_operation(&journal, &witness, &attempted).is_ok());

        let (status, checkpoint) = verify_journal_head(&journal, &witness)
            .unwrap_or_else(|error| panic!("anchored head verify failed: {error:?}"));
        assert_eq!(status, JournalHeadVerification::AlreadyAnchored);
        assert_eq!(checkpoint, attempted.checkpoint());

        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn a3_attempt_capability_survives_a_later_valid_witnessed_wal_suffix() {
        let path = test_path();
        let session = [0xA6; 32];
        let operation_id = OperationId([0x76; 16]);
        let sibling_id = OperationId([0x77; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 36).unwrap();
        let witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &witness).unwrap();
        journal
            .admit(operation_id, 1, context(session, 0x76), 1, [0x8C; 32])
            .unwrap();
        journal.mark_attempted(operation_id, 2, [0x8D; 32]).unwrap();
        let attempted = anchor_attempted_operation(
            &mut journal,
            &witness,
            genesis.checkpoint().generation,
            operation_id,
        )
        .unwrap();

        // A sibling WAL operation may be appended and externally anchored
        // without changing the original operation's Attempted event.
        journal
            .admit(sibling_id, 2, context(session, 0x77), 3, [0x8E; 32])
            .unwrap();
        let advanced = advance_checkpoint_after_external_verification(
            &journal,
            &witness,
            attempted.checkpoint().generation,
        )
        .unwrap();
        assert!(advanced.current.generation > attempted.checkpoint().generation);

        assert!(validate_attempted_operation(&journal, &witness, &attempted).is_ok());
        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn a3_attempt_capability_rejects_same_generation_witness_equivocation() {
        struct SameGenerationDifferentHead(JournalHeadCheckpoint);
        impl JournalHeadWitness for SameGenerationDifferentHead {
            fn load(
                &self,
                _session_fingerprint: [u8; 32],
            ) -> Result<Option<JournalHeadCheckpoint>, JournalHeadWitnessError> {
                Ok(Some(self.0))
            }

            fn compare_and_swap(
                &self,
                _session_fingerprint: [u8; 32],
                _expected_generation: Option<u64>,
                _next: JournalHeadCheckpoint,
            ) -> Result<JournalHeadCheckpoint, JournalHeadWitnessError> {
                Err(JournalHeadWitnessError::InvalidCheckpoint)
            }
        }

        let path = test_path();
        let session = [0xA7; 32];
        let operation_id = OperationId([0x78; 16]);
        let sibling_id = OperationId([0x79; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 37).unwrap();
        let witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &witness).unwrap();
        journal
            .admit(operation_id, 1, context(session, 0x78), 1, [0x8F; 32])
            .unwrap();
        journal.mark_attempted(operation_id, 2, [0x90; 32]).unwrap();
        let attempted = anchor_attempted_operation(
            &mut journal,
            &witness,
            genesis.checkpoint().generation,
            operation_id,
        )
        .unwrap();
        journal
            .admit(sibling_id, 2, context(session, 0x79), 3, [0x91; 32])
            .unwrap();
        let same_generation_different_head = JournalHeadCheckpoint {
            generation: attempted.checkpoint().generation,
            head: journal.head_candidate(),
        };

        assert!(matches!(
            validate_attempted_operation(
                &journal,
                &SameGenerationDifferentHead(same_generation_different_head),
                &attempted,
            ),
            Err(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id: id })
                if id == operation_id
        ));

        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn attempted_capability_becomes_stale_after_operation_advances_to_unknown() {
        let path = test_path();
        let session = [0xA2; 32];
        let operation_id = OperationId([0x72; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 32)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &witness)
            .unwrap_or_else(|error| panic!("genesis capability failed: {error:?}"));
        journal
            .admit(operation_id, 1, context(session, 0x72), 1, [0x83; 32])
            .unwrap();
        journal.mark_attempted(operation_id, 2, [0x84; 32]).unwrap();

        let attempted = anchor_attempted_operation(
            &mut journal,
            &witness,
            genesis.checkpoint().generation,
            operation_id,
        )
        .unwrap();

        journal.mark_unknown(operation_id, 3, [0x85; 32]).unwrap();
        assert!(matches!(
            validate_attempted_operation(&journal, &witness, &attempted),
            Err(JournalHeadAnchorError::AttemptedCapabilityStale { operation_id: id })
                if id == operation_id
        ));

        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn one_anchored_attempt_capability_is_minted_per_operation_and_journal_open() {
        let path = test_path();
        let session = [0xA3; 32];
        let operation_id = OperationId([0x73; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 33)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &witness)
            .unwrap_or_else(|error| panic!("genesis capability failed: {error:?}"));
        journal
            .admit(operation_id, 1, context(session, 0x73), 1, [0x86; 32])
            .unwrap();
        journal.mark_attempted(operation_id, 2, [0x87; 32]).unwrap();

        let _attempted = anchor_attempted_operation(
            &mut journal,
            &witness,
            genesis.checkpoint().generation,
            operation_id,
        )
        .unwrap();

        assert!(matches!(
            anchor_attempted_operation(
                &mut journal,
                &witness,
                2,
                operation_id
            ),
            Err(JournalHeadAnchorError::Journal(
                DurableOperationJournalError::AttemptedCapabilityConsumed
            ))
        ));

        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn attempted_capability_fails_closed_when_independent_witness_is_unavailable() {
        struct Unavailable;
        impl JournalHeadWitness for Unavailable {
            fn load(
                &self,
                _session_fingerprint: [u8; 32],
            ) -> Result<Option<JournalHeadCheckpoint>, JournalHeadWitnessError> {
                Err(JournalHeadWitnessError::Unavailable)
            }

            fn compare_and_swap(
                &self,
                _session_fingerprint: [u8; 32],
                _expected_generation: Option<u64>,
                _next: JournalHeadCheckpoint,
            ) -> Result<JournalHeadCheckpoint, JournalHeadWitnessError> {
                Err(JournalHeadWitnessError::Unavailable)
            }
        }

        let path = test_path();
        let session = [0xA4; 32];
        let operation_id = OperationId([0x74; 16]);
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 34)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        let trusted_witness = MemoryJournalHeadWitness::default();
        let genesis = verify_journal_head_capability(&journal, &trusted_witness)
            .unwrap_or_else(|error| panic!("genesis capability failed: {error:?}"));
        journal
            .admit(operation_id, 1, context(session, 0x74), 1, [0x88; 32])
            .unwrap();
        journal.mark_attempted(operation_id, 2, [0x89; 32]).unwrap();

        assert!(matches!(
            anchor_attempted_operation(
                &mut journal,
                &Unavailable,
                genesis.checkpoint().generation,
                operation_id,
            ),
            Err(JournalHeadAnchorError::Witness(JournalHeadWitnessError::Unavailable))
        ));
        assert!(!journal.anchored_attempt_capability_reserved(operation_id));

        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn checkpoint_rejects_truncated_valid_prefix_as_rollback() {
        let path = test_path();
        let session = [4; 32];
        let witness = MemoryJournalHeadWitness::default();
        let prefix_bytes;
        {
            let mut journal = DurableOperationEvidenceJournal::open(&path, session, 20)
                .unwrap_or_else(|error| panic!("open failed: {error:?}"));
            let (_, genesis) = verify_journal_head(&journal, &witness)
                .unwrap_or_else(|error| panic!("genesis anchor failed: {error:?}"));
            journal
                .admit(OperationId([3; 16]), 1, context(session, 3), 1, [6; 32])
                .unwrap_or_else(|error| panic!("first admission failed: {error:?}"));
            let first = advance_checkpoint_after_external_verification(
                &journal,
                &witness,
                genesis.generation,
            )
            .unwrap_or_else(|error| panic!("first advance failed: {error:?}"));
            prefix_bytes = fs::read(&path)
                .unwrap_or_else(|error| panic!("prefix read failed: {error:?}"));
            journal
                .admit(OperationId([4; 16]), 2, context(session, 4), 2, [7; 32])
                .unwrap_or_else(|error| panic!("second admission failed: {error:?}"));
            let _second = advance_checkpoint_after_external_verification(
                &journal,
                &witness,
                first.current.generation,
            )
            .unwrap_or_else(|error| panic!("second advance failed: {error:?}"));
        }
        fs::write(&path, prefix_bytes)
            .unwrap_or_else(|error| panic!("rollback fixture write failed: {error:?}"));
        let recovered = DurableOperationEvidenceJournal::open(&path, session, 20)
            .unwrap_or_else(|error| panic!("reopen failed: {error:?}"));
        assert!(matches!(
            verify_journal_head(&recovered, &witness),
            Err(JournalHeadAnchorError::RollbackDetected {
                anchored_sequence: 2,
                recovered_sequence: 1
            })
        ));
        drop(recovered);
        remove_journal(&path);
    }

    #[test]
    fn journal_prefix_index_is_reconstructed_after_restart() {
        let path = test_path();
        let session = [6; 32];
        let anchor;
        {
            let mut journal = DurableOperationEvidenceJournal::open(&path, session, 22)
                .unwrap_or_else(|error| panic!("open failed: {error:?}"));
            journal
                .admit(OperationId([5; 16]), 5, context(session, 5), 1, [8; 32])
                .unwrap_or_else(|error| panic!("admission failed: {error:?}"));
            anchor = journal.head_candidate();
        }
        let recovered = DurableOperationEvidenceJournal::open(&path, session, 22)
            .unwrap_or_else(|error| panic!("reopen failed: {error:?}"));
        assert!(recovered.verify_anchor_prefix(&anchor).is_ok());
        drop(recovered);
        remove_journal(&path);
    }

    #[test]
    fn journal_prefix_check_rejects_forked_digest_and_operation_sequence() {
        let path = test_path();
        let session = [7; 32];
        let mut journal = DurableOperationEvidenceJournal::open(&path, session, 23)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        journal
            .admit(OperationId([6; 16]), 6, context(session, 6), 1, [9; 32])
            .unwrap_or_else(|error| panic!("admission failed: {error:?}"));
        let anchor = journal.head_candidate();

        let mut wrong_digest = anchor;
        wrong_digest.wal_chain_digest = [0xA5; 32];
        assert!(matches!(
            journal.verify_anchor_prefix(&wrong_digest),
            Err(DurableOperationJournalError::JournalAnchorPrefixMismatch { sequence: 1 })
        ));

        let mut wrong_operation_sequence = anchor;
        wrong_operation_sequence.last_operation_sequence = Some(99);
        assert!(matches!(
            journal.verify_anchor_prefix(&wrong_operation_sequence),
            Err(DurableOperationJournalError::JournalAnchorPrefixMismatch { sequence: 1 })
        ));
        drop(journal);
        remove_journal(&path);
    }

    #[test]
    fn witness_compare_and_swap_rejects_stale_generation() {
        let path = test_path();
        let session = [5; 32];
        let journal = DurableOperationEvidenceJournal::open(&path, session, 21)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        let witness = MemoryJournalHeadWitness::default();
        let (_, checkpoint) = verify_journal_head(&journal, &witness)
            .unwrap_or_else(|error| panic!("anchor init failed: {error:?}"));
        let next = JournalHeadCheckpoint {
            generation: 2,
            head: checkpoint.head,
        };
        assert_eq!(
            witness.compare_and_swap(session, Some(0), next),
            Err(JournalHeadWitnessError::CompareAndSwapConflict)
        );
        drop(journal);
        remove_journal(&path);
    }
    #[test]
    fn witness_cas_has_one_winner_for_racing_generations() {
        use std::sync::Barrier;
        use std::thread;

        let witness = MemoryJournalHeadWitness::default();
        let session = [8; 32];
        let genesis = JournalHeadCheckpoint {
            generation: 1,
            head: DurableOperationJournalHead {
                session_fingerprint: session,
                clock_domain: 24,
                journal_sequence: 0,
                wal_chain_digest: [0; 32],
                last_operation_sequence: None,
            },
        };
        witness
            .compare_and_swap(session, None, genesis)
            .unwrap_or_else(|error| panic!("genesis CAS failed: {error:?}"));
        let barrier = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for id in [1_u8, 2_u8] {
            let witness = witness.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let next = JournalHeadCheckpoint {
                    generation: 2,
                    head: DurableOperationJournalHead {
                        session_fingerprint: session,
                        clock_domain: 24,
                        journal_sequence: 1,
                        wal_chain_digest: [id; 32],
                        last_operation_sequence: Some(u64::from(id)),
                    },
                };
                barrier.wait();
                witness.compare_and_swap(session, Some(1), next)
            }));
        }
        barrier.wait();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or_else(|_| panic!("CAS thread panicked")))
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(JournalHeadWitnessError::CompareAndSwapConflict))
                .count(),
            1
        );
    }

    #[test]
    fn unavailable_witness_fails_closed() {
        struct Unavailable;
        impl JournalHeadWitness for Unavailable {
            fn load(
                &self,
                _session_fingerprint: [u8; 32],
            ) -> Result<Option<JournalHeadCheckpoint>, JournalHeadWitnessError> {
                Err(JournalHeadWitnessError::Unavailable)
            }

            fn compare_and_swap(
                &self,
                _session_fingerprint: [u8; 32],
                _expected_generation: Option<u64>,
                _next: JournalHeadCheckpoint,
            ) -> Result<JournalHeadCheckpoint, JournalHeadWitnessError> {
                Err(JournalHeadWitnessError::Unavailable)
            }
        }

        let path = test_path();
        let journal = DurableOperationEvidenceJournal::open(&path, [9; 32], 25)
            .unwrap_or_else(|error| panic!("open failed: {error:?}"));
        assert!(matches!(
            verify_journal_head(&journal, &Unavailable),
            Err(JournalHeadAnchorError::Witness(JournalHeadWitnessError::Unavailable))
        ));
        drop(journal);
        remove_journal(&path);
    }

}
