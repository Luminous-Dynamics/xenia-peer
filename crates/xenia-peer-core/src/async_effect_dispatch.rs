// Copyright (c) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Non-blocking admission and outcome tracking for asynchronous transport effects.
//!
//! The gate protects the ordering boundary around an async send without
//! holding a mutex across the network future:
//!
//! 1. Prepare a one-shot operation permit after external authorization.
//! 2. Call begin_dispatch immediately before invoking the transport future.
//! 3. Await the send without holding the gate mutex.
//! 4. Record local transport acceptance, or conservatively record UNKNOWN.
//!
//! begin_dispatch is the logical dispatch-admission linearization point. If it
//! wins before revocation, that already-admitted send may finish after
//! revocation. If revocation wins first, dispatch is rejected. This contract
//! does not promise that no socket byte is physically written after the wall
//! clock instant at which revocation returns.
//!
//! A transport Ok(()) means only that the local transport accepted the
//! complete envelope according to its API. It does not prove peer receipt,
//! decode, application, display, or user observation. A send error or dropped
//! future is UNKNOWN unless a lower layer independently proves no dispatch
//! occurred. UNKNOWN blocks new mutations until externally verified
//! reconciliation. The caller must authenticate that reconciliation receipt.
//!
//! All gate locks are held only for bounded in-memory state transitions. Never
//! hold this mutex over await, socket I/O, encoding, file transfer, or a remote
//! acknowledgement. This is a local ordering primitive, not an authorization
//! engine or a durable journal.

use std::collections::{HashMap, VecDeque, hash_map::Entry};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::m1_session::M1Permission;
use crate::operation_evidence::{
    OperationDirection as EvidenceDirection, OperationId, OperationSnapshot,
    OperationState as EvidenceState,
};
use crate::operation_evidence_wal::{
    DurableOperationEvidenceJournal, VerifiedAdmittedOperation, VerifiedOperationJournalProjection,
};

/// Maximum number of prepared/in-flight/unknown dispatches retained at once.
pub const MAX_OUTSTANDING_ASYNC_DISPATCHES: usize = 4_096;
/// Maximum recent reconciliation receipts cached for in-memory idempotency.
pub const MAX_RECENT_DISPATCH_RECONCILIATIONS: usize = 1_024;

static NEXT_DISPATCH_GATE_ID: AtomicU64 = AtomicU64::new(1);

/// Direction of the protected data flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DispatchDirection {
    /// Host-originated data sent to the viewer.
    HostToViewer = 1,
    /// Viewer-originated data sent to the host.
    ViewerToHost = 2,
}

/// Payload-redacted identity of one logical transport dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchRequest {
    /// Exact stable operation identity minted and durably persisted by the WAL.
    /// The dispatch gate preserves these 16 bytes unchanged; it does not derive a second ID.
    pub operation_id: OperationId,
    /// Strictly increasing per-session sequence; never reset across rekey/regrant.
    pub operation_sequence: u64,
    /// Authenticated session fingerprint.
    pub session_fingerprint: [u8; 32],
    /// Exact permission lane independently authorized by the caller.
    pub lane: M1Permission,
    /// Direction across the host/viewer boundary.
    pub direction: DispatchDirection,
    /// Digest of the privacy-preserving operation/resource context.
    pub context_digest: [u8; 32],
    /// Current authority/rekey epoch independently checked by the caller.
    pub authority_epoch: u64,
    /// Exact immutable admission snapshot returned by the verified WAL capability.
    pub(crate) admission_snapshot: OperationSnapshot,
    /// Private identity of the exact open WAL writer that issued this request.
    pub(crate) journal_instance_id: [u8; 16],
}

/// Opaque, non-cloneable permit for one transport-dispatch admission.
#[must_use = "a dispatch permit must begin dispatch or be dropped before dispatch"]
#[derive(Debug)]
pub struct DispatchPermit {
    gate_id: u64,
    inner: Arc<Mutex<DispatchInner>>,
    request: DispatchRequest,
    consumed: bool,
}

impl Drop for DispatchPermit {
    fn drop(&mut self) {
        if self.consumed {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            let is_prepared = inner
                .operations
                .get(&self.request.operation_id)
                .is_some_and(|record| {
                    record.request == self.request
                        && matches!(record.state, OperationState::Prepared)
                });
            if is_prepared {
                inner.operations.remove(&self.request.operation_id);
                inner.prepared_count = inner.prepared_count.saturating_sub(1);
                inner.cancelled_before_dispatch_total =
                    inner.cancelled_before_dispatch_total.saturating_add(1);
            }
        }
    }
}

/// Result category at the local transport boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportDispatchOutcome {
    /// The transport API returned success for the complete envelope.
    ///
    /// This is not evidence of peer receipt or application.
    AcceptedByTransport,
    /// The transport/effect owner definitively proves no operation committed.
    NotCommitted,
    /// The transport was invoked but its local dispatch result is ambiguous.
    Unknown,
}

/// A local receipt for one dispatch boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchReceipt {
    /// Original operation identity.
    pub operation_id: OperationId,
    /// Authenticated session fingerprint.
    pub session_fingerprint: [u8; 32],
    /// Permission lane bound to the operation.
    pub lane: M1Permission,
    /// Direction bound to the operation.
    pub direction: DispatchDirection,
    /// Payload-redacted operation/resource context digest.
    pub context_digest: [u8; 32],
    /// Authority epoch at admission.
    pub authority_epoch: u64,
    /// Monotonic per-session operation sequence.
    pub operation_sequence: u64,
    /// Local transport outcome; never implies remote application.
    pub outcome: TransportDispatchOutcome,
    /// Digest of transport evidence supplied by the caller.
    pub evidence_digest: [u8; 32],
}

/// One-shot guard representing a transport dispatch admitted before await.
#[must_use = "a dispatch guard must record a result; dropping it records UNKNOWN"]
#[derive(Debug)]
pub struct DispatchGuard {
    inner: Arc<Mutex<DispatchInner>>,
    request: DispatchRequest,
    fallback_unknown_digest: [u8; 32],
    resolved: bool,
}

impl DispatchGuard {
    /// Record that the transport API accepted the complete envelope.
    #[cfg(test)]
    pub fn accepted_by_transport(
        mut self,
        evidence_digest: [u8; 32],
    ) -> Result<DispatchReceipt, DispatchGateError> {
        self.finish(
            TransportDispatchOutcome::AcceptedByTransport,
            evidence_digest,
        )
    }

    /// Record an ambiguous transport result.
    ///
    /// Use this for write errors/cancellation unless the transport has
    /// independently proved that no bytes or message were dispatched.
    #[cfg(test)]
    pub fn mark_unknown(
        mut self,
        evidence_digest: [u8; 32],
    ) -> Result<DispatchReceipt, DispatchGateError> {
        self.finish(TransportDispatchOutcome::Unknown, evidence_digest)
    }

    /// Persist the exact local transport-acceptance receipt before retiring
    /// the in-memory UNKNOWN barrier.
    ///
    /// Use this only when the operation's declared effect owner is the local
    /// transport adapter and its contract defines successful API acceptance
    /// as that operation's local commit point. The WAL Committed state then
    /// proves only this local transport boundary; it does not prove peer
    /// receipt, remote effect commit, or application processing. For operations
    /// whose owner is a remote receiver/application, do not use this method as
    /// a substitute for that owner's authenticated receipt.
    pub fn accepted_by_transport_with_wal(
        mut self,
        journal: &mut DurableOperationEvidenceJournal,
        at_ticks: u64,
        owner_receipt_digest: [u8; 32],
    ) -> Result<DispatchReceipt, DurableDispatchOutcomeError> {
        journal
            .mark_committed(self.request.operation_id, at_ticks, owner_receipt_digest)
            .map_err(DurableDispatchOutcomeError::Journal)?;
        self.finish(
            TransportDispatchOutcome::AcceptedByTransport,
            owner_receipt_digest,
        )
        .map_err(DurableDispatchOutcomeError::Gate)
    }

    /// Persist definitive non-commit before clearing the in-flight gate state.
    /// Only use when the effect/transport owner independently proves no commit.
    pub fn not_committed_with_wal(
        mut self,
        journal: &mut DurableOperationEvidenceJournal,
        at_ticks: u64,
        evidence_digest: [u8; 32],
    ) -> Result<DispatchReceipt, DurableDispatchOutcomeError> {
        journal
            .mark_not_committed(self.request.operation_id, at_ticks, evidence_digest)
            .map_err(DurableDispatchOutcomeError::Journal)?;
        self.finish(TransportDispatchOutcome::NotCommitted, evidence_digest)
            .map_err(DurableDispatchOutcomeError::Gate)
    }

    /// Persist UNKNOWN before resolving the guard. If the write fails, guard
    /// Drop still makes the in-memory gate UNKNOWN; journal reopen will also
    /// recover an unresolved durable Attempted record as UNKNOWN.
    pub fn mark_unknown_with_wal(
        mut self,
        journal: &mut DurableOperationEvidenceJournal,
        at_ticks: u64,
        evidence_digest: [u8; 32],
    ) -> Result<DispatchReceipt, DurableDispatchOutcomeError> {
        journal
            .mark_unknown(self.request.operation_id, at_ticks, evidence_digest)
            .map_err(DurableDispatchOutcomeError::Journal)?;
        self.finish(TransportDispatchOutcome::Unknown, evidence_digest)
            .map_err(DurableDispatchOutcomeError::Gate)
    }

    fn finish(
        &mut self,
        outcome: TransportDispatchOutcome,
        evidence_digest: [u8; 32],
    ) -> Result<DispatchReceipt, DispatchGateError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| DispatchGateError::LockPoisoned)?;
        let record = inner
            .operations
            .get(&self.request.operation_id)
            .copied()
            .ok_or(DispatchGateError::OperationNotFound)?;
        if record.request != self.request || !matches!(record.state, OperationState::InFlight) {
            return Err(DispatchGateError::OperationNotInFlight);
        }
        match outcome {
            TransportDispatchOutcome::AcceptedByTransport => {
                inner.operations.remove(&self.request.operation_id);
                inner.in_flight_count = inner.in_flight_count.saturating_sub(1);
                inner.accepted_total = inner.accepted_total.saturating_add(1);
            }
            TransportDispatchOutcome::NotCommitted => {
                inner.operations.remove(&self.request.operation_id);
                inner.in_flight_count = inner.in_flight_count.saturating_sub(1);
                inner.not_committed_total = inner.not_committed_total.saturating_add(1);
            }
            TransportDispatchOutcome::Unknown => {
                if let Some(record) = inner.operations.get_mut(&self.request.operation_id) {
                    record.state = OperationState::Unknown { evidence_digest };
                    inner.in_flight_count = inner.in_flight_count.saturating_sub(1);
                    inner.unknown_count = inner.unknown_count.saturating_add(1);
                }
            }
        }
        self.resolved = true;
        Ok(DispatchReceipt {
            operation_id: self.request.operation_id,
            session_fingerprint: self.request.session_fingerprint,
            lane: self.request.lane,
            direction: self.request.direction,
            context_digest: self.request.context_digest,
            authority_epoch: self.request.authority_epoch,
            operation_sequence: self.request.operation_sequence,
            outcome,
            evidence_digest,
        })
    }
}

impl Drop for DispatchGuard {
    fn drop(&mut self) {
        if self.resolved {
            return;
        }
        if let Ok(mut inner) = self.inner.lock()
            && let Some(record) = inner.operations.get_mut(&self.request.operation_id)
            && record.request == self.request
            && matches!(record.state, OperationState::InFlight)
        {
            // Future cancellation, task abortion, or panic is ambiguous.
            // The fallback digest is a marker, not an attestation.
            record.state = OperationState::Unknown {
                evidence_digest: self.fallback_unknown_digest,
            };
            inner.in_flight_count = inner.in_flight_count.saturating_sub(1);
            inner.unknown_count = inner.unknown_count.saturating_add(1);
        }
    }
}

/// Outcome proven by an independently authenticated reconciliation receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchReconciliationOutcome {
    /// A trusted transport/effect owner proves no dispatch occurred.
    NotDispatched,
    /// A trusted transport/effect owner proves local transport acceptance.
    TransportAccepted,
    /// A trusted remote observer proves receipt at the named remote boundary.
    PeerObserved,
}

/// Idempotent record of an independently verified reconciliation decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchReconciliationReceipt {
    /// Reconciled operation identity.
    pub operation_id: OperationId,
    /// Original UNKNOWN evidence digest.
    pub original_unknown_digest: [u8; 32],
    /// Independently established outcome.
    pub outcome: DispatchReconciliationOutcome,
    /// Digest of the externally verified receipt.
    pub receipt_digest: [u8; 32],
}

/// Receipt for the local revocation linearization point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchRevocationReceipt {
    /// Session fingerprint.
    pub session_fingerprint: [u8; 32],
    /// Authority epoch before revocation.
    pub previous_epoch: u64,
    /// Revoked authority epoch.
    pub revoked_epoch: u64,
    /// Digest of caller-supplied authenticated revocation evidence.
    pub evidence_digest: [u8; 32],
    /// Sends admitted before revocation that are still in flight.
    ///
    /// These operations may finish after this receipt. They are not silently
    /// cancelled or reclassified as not dispatched.
    pub in_flight_operations: Vec<OperationId>,
}

/// Receipt for reactivation after externally verified new consent/authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchReactivationReceipt {
    /// Session fingerprint.
    pub session_fingerprint: [u8; 32],
    /// Revoked epoch.
    pub previous_epoch: u64,
    /// New active authority epoch.
    pub active_epoch: u64,
    /// Digest of caller-supplied regrant evidence.
    pub evidence_digest: [u8; 32],
}

/// An operation whose WAL-recovered latest state is UNKNOWN.
///
/// The request must be reconstructed from authenticated WAL identity fields,
/// not from caller-supplied live network data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveredUnknownDispatch {
    /// Original operation identity and authorization context.
    pub request: DispatchRequest,
    /// Digest of the durable UNKNOWN event created during WAL recovery.
    pub evidence_digest: [u8; 32],
}

/// An operation durably admitted but not durably marked attempted.
///
/// This state is safe to resume only with the same operation identity and
/// context, and only when the caller has freshly established the exact current
/// authority epoch. It must never be reconstructed from a missing WAL record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveredUnattemptedDispatch {
    /// Original operation identity and authorization context.
    pub request: DispatchRequest,
}

/// Complete recovery projection supplied after the durable WAL is verified.
///
/// Every attempted operation lacking a durable owner result must appear in
/// unresolved_unknowns. Every admitted operation with no Attempted or terminal
/// event must appear in unattempted. An omitted operation can leave a consumed
/// sequence permanently orphaned, so callers must build both lists from a
/// complete replay of the verified operation journal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DispatchRecoveryState {
    /// Highest durably admitted operation sequence, including terminal ops.
    pub last_admitted_sequence: Option<u64>,
    /// All unresolved UNKNOWN operations recovered from the durable WAL.
    pub unresolved_unknowns: Vec<RecoveredUnknownDispatch>,
    /// All durably admitted operations proven not to have reached the owner.
    pub unattempted: Vec<RecoveredUnattemptedDispatch>,
}

/// Bounded observation of the local asynchronous dispatch gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchGateSnapshot {
    /// Session fingerprint bound to this gate.
    pub session_fingerprint: [u8; 32],
    /// Current authority epoch.
    pub authority_epoch: u64,
    /// Whether new dispatch admissions are permitted.
    pub active: bool,
    /// Currently outstanding operation IDs (prepared, recovered, in-flight, unknown).
    pub operation_count: usize,
    /// Permits prepared but not yet dispatched.
    pub prepared_operations: usize,
    /// Recovered admissions proven not to have been attempted.
    pub recovered_unattempted_operations: usize,
    /// Dispatches admitted and not yet resolved.
    pub in_flight_operations: usize,
    /// Ambiguous dispatches awaiting reconciliation.
    pub unknown_operations: usize,
    /// Locally accepted transport sends.
    pub accepted_operations: usize,
    /// In-flight operations with an owner-proven not-committed outcome.
    pub not_committed_operations: usize,
    /// Cumulative permits invalidated/dropped before dispatch.
    pub cancelled_before_dispatch: usize,
    /// Cumulative reconciled unknown dispatches.
    pub reconciled_operations: usize,
}

/// Fail-closed errors from the asynchronous dispatch gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchGateError {
    /// Process-wide gate identity was exhausted.
    GateIdExhausted,
    /// Internal mutex was poisoned.
    LockPoisoned,
    /// Request belongs to another authenticated session.
    SessionMismatch,
    /// Permit belongs to another gate instance.
    ForeignPermit,
    /// Gate has been revoked.
    Revoked,
    /// Request epoch does not equal the current authority epoch.
    AuthorityEpochMismatch {
        /// Current epoch.
        current: u64,
        /// Requested epoch.
        requested: u64,
    },
    /// Operation ID has already been consumed.
    DuplicateOperation,
    /// An UNKNOWN send must be reconciled before a new mutation.
    UnknownOutcomeOutstanding,
    /// Maximum outstanding prepared/in-flight/unknown dispatch capacity is exhausted.
    OperationCapacityFull,
    /// The operation is not present in this gate.
    OperationNotFound,
    /// The operation is not currently in flight.
    OperationNotInFlight,
    /// The operation does not have an UNKNOWN result to reconcile.
    UnknownOperationNotFound,
    /// A conflicting reconciliation receipt was supplied.
    ReconciliationConflict,
    /// Reactivation was attempted on an active gate.
    NotRevoked,
    /// The caller supplied an operation sequence which is not strictly increasing.
    NonMonotonicOperationSequence {
        /// Last admitted operation sequence.
        previous: u64,
        /// Requested operation sequence.
        observed: u64,
    },
    /// The operation ID does not match the canonical session/epoch/lane/sequence/context digest.
    OperationIdentityMismatch,
    /// The new authority epoch must strictly increase.
    NonMonotonicEpoch {
        /// Current epoch.
        current: u64,
        /// Requested epoch.
        requested: u64,
    },
    /// In-flight dispatches must resolve before reactivation.
    InFlightOutstanding,
    /// Durable attempt/compensation state became uncertain; reopen from WAL.
    GateFailedClosed,
    /// A permit was presented with a different open journal writer instance.
    JournalInstanceMismatch,
    /// The recovered WAL projection is incomplete or internally inconsistent.
    InvalidRecoveryState,
    /// The WAL admission capability no longer matches a current Admitted record.
    StaleWalAdmission,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GatePhase {
    Active,
    Revoked,
    FailedClosed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OperationState {
    Prepared,
    RecoveredNotAttempted,
    InFlight,
    Unknown { evidence_digest: [u8; 32] },
}

#[derive(Clone, Copy, Debug)]
struct OperationRecord {
    request: DispatchRequest,
    state: OperationState,
}

#[derive(Debug)]
struct DispatchInner {
    session_fingerprint: [u8; 32],
    journal_instance_id: [u8; 16],
    authority_epoch: u64,
    last_admitted_sequence: Option<u64>,
    phase: GatePhase,
    operations: HashMap<OperationId, OperationRecord>,
    prepared_count: usize,
    in_flight_count: usize,
    unknown_count: usize,
    recent_reconciliations: HashMap<OperationId, DispatchReconciliationReceipt>,
    reconciliation_order: VecDeque<OperationId>,
    accepted_total: usize,
    not_committed_total: usize,
    cancelled_before_dispatch_total: usize,
    reconciled_total: usize,
}

/// Failure to persist an effect-owner result or resolve its in-memory guard.
#[derive(Debug)]
pub enum DurableDispatchOutcomeError {
    /// The durable WAL could not record the owner outcome.
    Journal(crate::operation_evidence_wal::DurableOperationJournalError),
    /// The in-memory guard could not be resolved after WAL persistence.
    Gate(DispatchGateError),
}

/// Failure to cross the durable Attempted barrier and local dispatch gate.
#[derive(Debug)]
pub enum DurableDispatchCancelError {
    /// The prepared permit or gate state did not match.
    Gate(DispatchGateError),
    /// The live WAL could not release the unattempted admission reservation.
    Journal(crate::operation_evidence_wal::DurableOperationJournalError),
}

/// Failure to cross the durable Attempted barrier and local dispatch gate.
#[derive(Debug)]
pub enum DurableDispatchStartError {
    /// The not-committed record must be ordered after the Attempted record.
    InvalidTickOrder,
    /// The durable WAL could not record or validate the Attempted boundary.
    Journal(crate::operation_evidence_wal::DurableOperationJournalError),
    /// The local gate rejected dispatch after the Attempted record was durable.
    Gate(DispatchGateError),
    /// The gate rejected dispatch and the definitive not-committed record could
    /// not be persisted. This gate instance is failed closed and cannot admit
    /// new effects; reopen from the WAL and reconcile before continuing.
    NotCommittedPersistence {
        /// The local gate rejection.
        gate_error: DispatchGateError,
        /// The failed WAL persistence operation.
        journal_error: crate::operation_evidence_wal::DurableOperationJournalError,
    },
}

/// Non-blocking local state machine for async transport dispatch admission.
///
/// All external authorization, consent, scope, freshness and resource checks
/// must happen before prepare_after_admission. The gate serializes only local
/// in-memory state transitions. It does not perform persistence or signatures.
#[derive(Debug)]
pub struct TransportDispatchGate {
    gate_id: u64,
    inner: Arc<Mutex<DispatchInner>>,
}

impl TransportDispatchGate {
    /// Empty-gate constructor for isolated unit tests only. Production gates,
    /// including new sessions, must be created from a complete verified WAL
    /// projection so no prior UNKNOWN operation can be omitted.
    #[cfg(test)]
    pub fn new(
        session_fingerprint: [u8; 32],
        authority_epoch: u64,
    ) -> Result<Self, DispatchGateError> {
        Self::restore_inner(
            session_fingerprint,
            [0; 16],
            authority_epoch,
            DispatchRecoveryState::default(),
        )
    }

    /// Restore a gate after process restart using a complete projection of the
    /// verified operation WAL.
    ///
    /// Every Attempted operation without a durable terminal owner result must
    /// be supplied as unresolved UNKNOWN. The durable journal, not this
    /// in-memory gate, remains the source of truth for the projection.
    fn restore_inner(
        session_fingerprint: [u8; 32],
        journal_instance_id: [u8; 16],
        authority_epoch: u64,
        recovery: DispatchRecoveryState,
    ) -> Result<Self, DispatchGateError> {
        let last_admitted_sequence = recovery.last_admitted_sequence;
        let mut operations = HashMap::new();
        for unknown in recovery.unresolved_unknowns {
            let request = unknown.request;
            let Some(high_water) = last_admitted_sequence else {
                return Err(DispatchGateError::InvalidRecoveryState);
            };
            if request.session_fingerprint != session_fingerprint
                || request.authority_epoch > authority_epoch
                || request.operation_sequence == 0
                || request.operation_sequence > high_water
                || operations.len() >= MAX_OUTSTANDING_ASYNC_DISPATCHES
            {
                return Err(DispatchGateError::InvalidRecoveryState);
            }
            let previous = operations.insert(
                request.operation_id,
                OperationRecord {
                    request,
                    state: OperationState::Unknown {
                        evidence_digest: unknown.evidence_digest,
                    },
                },
            );
            if previous.is_some() {
                return Err(DispatchGateError::InvalidRecoveryState);
            }
        }
        for unattempted in recovery.unattempted {
            let request = unattempted.request;
            let Some(high_water) = last_admitted_sequence else {
                return Err(DispatchGateError::InvalidRecoveryState);
            };
            if request.session_fingerprint != session_fingerprint
                || request.authority_epoch != authority_epoch
                || request.operation_sequence == 0
                || request.operation_sequence > high_water
                || operations.len() >= MAX_OUTSTANDING_ASYNC_DISPATCHES
            {
                return Err(DispatchGateError::InvalidRecoveryState);
            }
            let previous = operations.insert(
                request.operation_id,
                OperationRecord {
                    request,
                    state: OperationState::RecoveredNotAttempted,
                },
            );
            if previous.is_some() {
                return Err(DispatchGateError::InvalidRecoveryState);
            }
        }
        let unknown_count = operations
            .values()
            .filter(|record| matches!(record.state, OperationState::Unknown { .. }))
            .count();
        let gate_id = NEXT_DISPATCH_GATE_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| DispatchGateError::GateIdExhausted)?;
        Ok(Self {
            gate_id,
            inner: Arc::new(Mutex::new(DispatchInner {
                session_fingerprint,
                journal_instance_id,
                authority_epoch,
                last_admitted_sequence,
                phase: GatePhase::Active,
                operations,
                prepared_count: 0,
                in_flight_count: 0,
                unknown_count,
                recent_reconciliations: HashMap::new(),
                reconciliation_order: VecDeque::new(),
                accepted_total: 0,
                not_committed_total: 0,
                cancelled_before_dispatch_total: 0,
                reconciled_total: 0,
            })),
        })
    }

    /// Test-only compatibility surface for isolated gate unit tests. Production
    /// restoration must use a complete VerifiedOperationJournalProjection.
    #[cfg(test)]
    pub fn restore(
        session_fingerprint: [u8; 32],
        authority_epoch: u64,
        recovery: DispatchRecoveryState,
    ) -> Result<Self, DispatchGateError> {
        for unknown in &recovery.unresolved_unknowns {
            let request = unknown.request;
            if request.operation_id
                != derive_dispatch_operation_id(
                    request.session_fingerprint,
                    request.authority_epoch,
                    request.lane,
                    request.direction,
                    request.operation_sequence,
                    request.context_digest,
                )
            {
                return Err(DispatchGateError::InvalidRecoveryState);
            }
        }
        for unattempted in &recovery.unattempted {
            let request = unattempted.request;
            if request.operation_id
                != derive_dispatch_operation_id(
                    request.session_fingerprint,
                    request.authority_epoch,
                    request.lane,
                    request.direction,
                    request.operation_sequence,
                    request.context_digest,
                )
            {
                return Err(DispatchGateError::InvalidRecoveryState);
            }
        }
        Self::restore_inner(session_fingerprint, [0; 16], authority_epoch, recovery)
    }

    /// Restore the dispatch gate from a complete, integrity-verified WAL
    /// projection. The WAL's OperationIds are copied unchanged.
    pub fn restore_from_verified_projection(
        session_fingerprint: [u8; 32],
        authority_epoch: u64,
        projection: VerifiedOperationJournalProjection,
    ) -> Result<Self, DispatchGateError> {
        if projection.session_fingerprint() != session_fingerprint {
            return Err(DispatchGateError::SessionMismatch);
        }
        let head = projection.journal_head();
        let journal_instance_id = projection.journal_instance_id();
        let mut recovery = DispatchRecoveryState {
            last_admitted_sequence: head.last_operation_sequence,
            ..DispatchRecoveryState::default()
        };
        for snapshot in projection.snapshots() {
            let request = dispatch_request_from_snapshot(*snapshot, journal_instance_id)?;
            match snapshot.state {
                EvidenceState::Admitted => {
                    if request.authority_epoch != authority_epoch {
                        return Err(DispatchGateError::AuthorityEpochMismatch {
                            current: authority_epoch,
                            requested: request.authority_epoch,
                        });
                    }
                    recovery
                        .unattempted
                        .push(RecoveredUnattemptedDispatch { request });
                }
                EvidenceState::Attempted | EvidenceState::Unknown => {
                    let evidence_digest = projection
                        .events()
                        .iter()
                        .rev()
                        .find(|event| event.operation_id == snapshot.operation_id)
                        .map(|event| event.evidence_digest)
                        .ok_or(DispatchGateError::InvalidRecoveryState)?;
                    recovery.unresolved_unknowns.push(RecoveredUnknownDispatch {
                        request,
                        evidence_digest,
                    });
                }
                EvidenceState::Committed
                | EvidenceState::Observed
                | EvidenceState::Rejected
                | EvidenceState::NotCommitted
                | EvidenceState::ReconciledNotCommitted
                | EvidenceState::ReconciledCommitted
                | EvidenceState::ReconciledObserved => {
                    // Terminal/non-dispatchable states consume their sequence
                    // but must never recreate a dispatch permit.
                }
            }
        }
        Self::restore_inner(
            session_fingerprint,
            journal_instance_id,
            authority_epoch,
            recovery,
        )
    }

    /// Test-only raw-request surface retained for the gate's isolated unit
    /// tests. Production callers must obtain a durable WAL admission token.
    #[cfg(test)]
    pub fn prepare_after_admission(
        &self,
        request: DispatchRequest,
    ) -> Result<DispatchPermit, DispatchGateError> {
        let expected = derive_dispatch_operation_id(
            request.session_fingerprint,
            request.authority_epoch,
            request.lane,
            request.direction,
            request.operation_sequence,
            request.context_digest,
        );
        if request.operation_id != expected {
            return Err(DispatchGateError::OperationIdentityMismatch);
        }
        self.prepare_request(request)
    }

    /// Reserve a one-shot dispatch permit from an opaque WAL-backed admission.
    /// The exact persisted operation ID is preserved; the gate only revalidates
    /// the current session, authority epoch, sequence and outstanding UNKNOWN
    /// barrier.
    pub fn prepare_after_verified_admission(
        &self,
        journal: &mut DurableOperationEvidenceJournal,
        admission: VerifiedAdmittedOperation,
    ) -> Result<DispatchPermit, DispatchGateError> {
        journal
            .validate_verified_admission(&admission)
            .map_err(map_wal_capability_error)?;
        let journal_instance_id = admission.journal_instance_id();
        if journal.journal_instance_id() != journal_instance_id {
            return Err(DispatchGateError::StaleWalAdmission);
        }
        let request = dispatch_request_from_snapshot(admission.snapshot(), journal_instance_id)?;
        let permit = self.prepare_request(request)?;
        if let Err(error) = journal.consume_verified_admission(&admission) {
            // Do not leave a prepared permit alive if the journal could not
            // reserve this OperationId for this one gate.
            drop(permit);
            return Err(map_wal_capability_error(error));
        }
        Ok(permit)
    }

    fn prepare_request(
        &self,
        request: DispatchRequest,
    ) -> Result<DispatchPermit, DispatchGateError> {
        let mut inner = self.lock()?;
        if request.session_fingerprint != inner.session_fingerprint {
            return Err(DispatchGateError::SessionMismatch);
        }
        if request.journal_instance_id != inner.journal_instance_id {
            return Err(DispatchGateError::StaleWalAdmission);
        }
        if inner.phase == GatePhase::FailedClosed {
            return Err(DispatchGateError::GateFailedClosed);
        }
        if inner.phase != GatePhase::Active {
            return Err(DispatchGateError::Revoked);
        }
        if request.authority_epoch != inner.authority_epoch {
            return Err(DispatchGateError::AuthorityEpochMismatch {
                current: inner.authority_epoch,
                requested: request.authority_epoch,
            });
        }
        if inner.unknown_count > 0 {
            return Err(DispatchGateError::UnknownOutcomeOutstanding);
        }
        if let Some(record) = inner.operations.get_mut(&request.operation_id) {
            if record.request == request
                && matches!(record.state, OperationState::RecoveredNotAttempted)
            {
                // The verified WAL proves this exact operation was admitted
                // but never reached its effect owner. Resume the same identity;
                // never allocate a replacement sequence or operation ID.
                record.state = OperationState::Prepared;
                inner.prepared_count = inner.prepared_count.saturating_add(1);
                return Ok(DispatchPermit {
                    gate_id: self.gate_id,
                    inner: Arc::clone(&self.inner),
                    request,
                    consumed: false,
                });
            }
            return Err(DispatchGateError::DuplicateOperation);
        }
        if let Some(previous) = inner.last_admitted_sequence
            && request.operation_sequence <= previous
        {
            return Err(DispatchGateError::NonMonotonicOperationSequence {
                previous,
                observed: request.operation_sequence,
            });
        }
        if inner.operations.len() >= MAX_OUTSTANDING_ASYNC_DISPATCHES {
            return Err(DispatchGateError::OperationCapacityFull);
        }
        inner.last_admitted_sequence = Some(request.operation_sequence);
        match inner.operations.entry(request.operation_id) {
            Entry::Vacant(entry) => {
                entry.insert(OperationRecord {
                    request,
                    state: OperationState::Prepared,
                });
                inner.prepared_count = inner.prepared_count.saturating_add(1);
            }
            Entry::Occupied(_) => return Err(DispatchGateError::DuplicateOperation),
        }
        Ok(DispatchPermit {
            gate_id: self.gate_id,
            inner: Arc::clone(&self.inner),
            request,
            consumed: false,
        })
    }

    /// Explicitly cancel a prepared WAL-backed permit before the Attempted
    /// barrier. This releases the in-process journal reservation while the
    /// operation is still Admitted, allowing a fresh capability to be minted.
    /// Dropping a permit without this method is fail-closed: the journal keeps
    /// the capability consumed until the writer is reopened.
    pub fn cancel_prepared_with_wal(
        &self,
        journal: &mut DurableOperationEvidenceJournal,
        mut permit: DispatchPermit,
    ) -> Result<(), DurableDispatchCancelError> {
        if permit.gate_id != self.gate_id || !Arc::ptr_eq(&permit.inner, &self.inner) {
            return Err(DurableDispatchCancelError::Gate(
                DispatchGateError::ForeignPermit,
            ));
        }
        if journal.journal_instance_id() != permit.request.journal_instance_id {
            self.fail_closed();
            return Err(DurableDispatchCancelError::Gate(
                DispatchGateError::JournalInstanceMismatch,
            ));
        }
        let mut inner = self.lock().map_err(DurableDispatchCancelError::Gate)?;
        if inner.phase == GatePhase::FailedClosed {
            return Err(DurableDispatchCancelError::Gate(
                DispatchGateError::GateFailedClosed,
            ));
        }
        let record = inner
            .operations
            .get(&permit.request.operation_id)
            .copied()
            .ok_or(DurableDispatchCancelError::Gate(
                DispatchGateError::OperationNotFound,
            ))?;
        if record.request != permit.request || !matches!(record.state, OperationState::Prepared) {
            return Err(DurableDispatchCancelError::Gate(
                DispatchGateError::OperationNotInFlight,
            ));
        }
        if let Err(error) =
            journal.release_unattempted_dispatch_capability(permit.request.operation_id)
        {
            inner.phase = GatePhase::FailedClosed;
            return Err(DurableDispatchCancelError::Journal(error));
        }
        if let Some(record) = inner.operations.get_mut(&permit.request.operation_id) {
            record.state = OperationState::RecoveredNotAttempted;
        }
        inner.prepared_count = inner.prepared_count.saturating_sub(1);
        inner.cancelled_before_dispatch_total =
            inner.cancelled_before_dispatch_total.saturating_add(1);
        permit.consumed = true;
        drop(inner);
        drop(permit);
        Ok(())
    }

    /// Persist and sync the Attempted barrier before crossing the local
    /// dispatch linearization point. Production callers must use this method
    /// instead of calling the gate without a durable WAL Attempted record.
    ///
    /// If revocation or another gate condition wins after the Attempted sync
    /// but before dispatch admission, this method records a definitive
    /// NotCommitted result before returning. If that compensating WAL write
    /// fails, the journal is poisoned/unhealthy and callers must stop all new
    /// protected effects. A process crash after Attempted but before this
    /// method returns is recovered as UNKNOWN by journal replay.
    pub fn begin_dispatch_after_durable_attempt(
        &self,
        journal: &mut DurableOperationEvidenceJournal,
        permit: DispatchPermit,
        attempted_at_ticks: u64,
        attempted_evidence_digest: [u8; 32],
        not_committed_at_ticks: u64,
        not_committed_evidence_digest: [u8; 32],
    ) -> Result<DispatchGuard, DurableDispatchStartError> {
        if permit.gate_id != self.gate_id || !Arc::ptr_eq(&permit.inner, &self.inner) {
            return Err(DurableDispatchStartError::Gate(
                DispatchGateError::ForeignPermit,
            ));
        }
        let request = permit.request;
        if journal.journal_instance_id() != request.journal_instance_id {
            self.fail_closed();
            drop(permit);
            return Err(DurableDispatchStartError::Gate(
                DispatchGateError::JournalInstanceMismatch,
            ));
        }
        if not_committed_at_ticks <= attempted_at_ticks {
            if journal.is_poisoned()
                || journal
                    .release_unattempted_dispatch_capability(request.operation_id)
                    .is_err()
                || self.return_prepared_permit_to_unattempted(permit).is_err()
            {
                self.fail_closed();
            }
            return Err(DurableDispatchStartError::InvalidTickOrder);
        }
        let evidence_direction = match request.direction {
            DispatchDirection::HostToViewer => EvidenceDirection::HostToViewer,
            DispatchDirection::ViewerToHost => EvidenceDirection::ViewerToHost,
        };
        let operation_id = request.operation_id;
        if let Err(journal_error) =
            journal.validate_dispatch_binding(&request.admission_snapshot)
        {
            // A binding rejection before Attempted cannot invoke an effect.
            // Release the consumed capability only when the exact writer is
            // healthy and the operation remains Admitted.
            if journal.is_poisoned()
                || journal
                    .release_unattempted_dispatch_capability(operation_id)
                    .is_err()
                || self.return_prepared_permit_to_unattempted(permit).is_err()
            {
                self.fail_closed();
            }
            return Err(DurableDispatchStartError::Journal(journal_error));
        }
        if let Err(journal_error) =
            journal.mark_attempted(operation_id, attempted_at_ticks, attempted_evidence_digest)
        {
            // If the writer is still healthy, append_command rejected before
            // touching the file (e.g. clock regression/capacity). The effect
            // was not invoked, so release the token reservation and let Drop
            // cancel this Prepared permit; the caller may mint a fresh token.
            // If the writer is poisoned, the append/sync outcome is uncertain:
            // block this gate and require WAL reopen/recovery.
            if journal.is_poisoned()
                || journal
                    .release_unattempted_dispatch_capability(operation_id)
                    .is_err()
                || self.return_prepared_permit_to_unattempted(permit).is_err()
            {
                self.fail_closed();
            }
            return Err(DurableDispatchStartError::Journal(journal_error));
        }

        match self.begin_dispatch_inner(permit) {
            Ok(guard) => Ok(guard),
            Err(gate_error) => match journal.mark_not_committed(
                operation_id,
                not_committed_at_ticks,
                not_committed_evidence_digest,
            ) {
                Ok(_) => Err(DurableDispatchStartError::Gate(gate_error)),
                Err(journal_error) => {
                    // Attempted is durable but NotCommitted is not. Even though
                    // no transport future was invoked, the gate must not admit
                    // another mutation until WAL reopen/recovery resolves the
                    // ambiguous durable prefix.
                    self.fail_closed();
                    Err(DurableDispatchStartError::NotCommittedPersistence {
                        gate_error,
                        journal_error,
                    })
                }
            },
        }
    }

    /// Test-only local gate transition. Production dispatch must use
    /// begin_dispatch_after_durable_attempt so the WAL Attempted barrier is
    /// synced before the gate admits the transport invocation.
    #[cfg(test)]
    pub fn begin_dispatch(
        &self,
        permit: DispatchPermit,
    ) -> Result<DispatchGuard, DispatchGateError> {
        self.begin_dispatch_inner(permit)
    }

    fn return_prepared_permit_to_unattempted(
        &self,
        mut permit: DispatchPermit,
    ) -> Result<(), DispatchGateError> {
        if permit.gate_id != self.gate_id || !Arc::ptr_eq(&permit.inner, &self.inner) {
            return Err(DispatchGateError::ForeignPermit);
        }
        let mut inner = self.lock()?;
        if inner.phase == GatePhase::FailedClosed {
            return Err(DispatchGateError::GateFailedClosed);
        }
        let record = inner
            .operations
            .get_mut(&permit.request.operation_id)
            .ok_or(DispatchGateError::OperationNotFound)?;
        if record.request != permit.request || !matches!(record.state, OperationState::Prepared) {
            return Err(DispatchGateError::OperationNotInFlight);
        }
        record.state = OperationState::RecoveredNotAttempted;
        inner.prepared_count = inner.prepared_count.saturating_sub(1);
        inner.cancelled_before_dispatch_total =
            inner.cancelled_before_dispatch_total.saturating_add(1);
        permit.consumed = true;
        drop(inner);
        drop(permit);
        Ok(())
    }

    fn begin_dispatch_inner(
        &self,
        mut permit: DispatchPermit,
    ) -> Result<DispatchGuard, DispatchGateError> {
        if permit.gate_id != self.gate_id || !Arc::ptr_eq(&permit.inner, &self.inner) {
            return Err(DispatchGateError::ForeignPermit);
        }
        let mut inner = self.lock()?;
        if permit.request.session_fingerprint != inner.session_fingerprint {
            return Err(DispatchGateError::SessionMismatch);
        }
        if inner.phase == GatePhase::FailedClosed {
            return Err(DispatchGateError::GateFailedClosed);
        }
        if inner.phase != GatePhase::Active {
            return Err(DispatchGateError::Revoked);
        }
        if permit.request.authority_epoch != inner.authority_epoch {
            return Err(DispatchGateError::AuthorityEpochMismatch {
                current: inner.authority_epoch,
                requested: permit.request.authority_epoch,
            });
        }
        let record = inner
            .operations
            .get_mut(&permit.request.operation_id)
            .ok_or(DispatchGateError::OperationNotFound)?;
        if record.request != permit.request || !matches!(record.state, OperationState::Prepared) {
            return Err(DispatchGateError::OperationNotInFlight);
        }
        record.state = OperationState::InFlight;
        inner.prepared_count = inner.prepared_count.saturating_sub(1);
        inner.in_flight_count = inner.in_flight_count.saturating_add(1);
        permit.consumed = true;
        let request = permit.request;
        drop(inner);
        drop(permit);
        Ok(DispatchGuard {
            inner: Arc::clone(&self.inner),
            request,
            fallback_unknown_digest: abandoned_guard_digest(&request),
            resolved: false,
        })
    }

    /// Revoke future dispatch admissions at a strictly newer authority epoch.
    ///
    /// Prepared permits are invalidated. In-flight sends admitted earlier are
    /// returned in the receipt and may finish after this call. This operation
    /// never waits for network I/O.
    pub fn revoke(
        &self,
        revoked_epoch: u64,
        evidence_digest: [u8; 32],
    ) -> Result<DispatchRevocationReceipt, DispatchGateError> {
        let mut inner = self.lock()?;
        if inner.phase == GatePhase::FailedClosed {
            return Err(DispatchGateError::GateFailedClosed);
        }
        if inner.phase != GatePhase::Active {
            return Err(DispatchGateError::Revoked);
        }
        if revoked_epoch <= inner.authority_epoch {
            return Err(DispatchGateError::NonMonotonicEpoch {
                current: inner.authority_epoch,
                requested: revoked_epoch,
            });
        }
        let previous_epoch = inner.authority_epoch;
        let unstarted_operations: Vec<_> = inner
            .operations
            .iter()
            .filter_map(|(operation_id, record)| {
                matches!(
                    record.state,
                    OperationState::Prepared | OperationState::RecoveredNotAttempted
                )
                .then_some((
                    *operation_id,
                    matches!(record.state, OperationState::Prepared),
                ))
            })
            .collect();
        for (operation_id, was_prepared) in unstarted_operations {
            inner.operations.remove(&operation_id);
            if was_prepared {
                inner.prepared_count = inner.prepared_count.saturating_sub(1);
            }
            inner.cancelled_before_dispatch_total =
                inner.cancelled_before_dispatch_total.saturating_add(1);
        }
        let mut in_flight_operations: Vec<_> = inner
            .operations
            .iter()
            .filter_map(|(operation_id, record)| {
                matches!(record.state, OperationState::InFlight).then_some(*operation_id)
            })
            .collect();
        in_flight_operations.sort_unstable_by_key(|operation_id| operation_id.0);
        inner.authority_epoch = revoked_epoch;
        inner.phase = GatePhase::Revoked;
        Ok(DispatchRevocationReceipt {
            session_fingerprint: inner.session_fingerprint,
            previous_epoch,
            revoked_epoch,
            evidence_digest,
            in_flight_operations,
        })
    }

    /// Reconcile one UNKNOWN result after the caller authenticates an
    /// independent receipt tied to the exact operation ID.
    ///
    /// Repeating the same decision and receipt digest is idempotent. Conflicts
    /// fail closed. This method does not verify the external receipt.
    pub fn reconcile_unknown(
        &self,
        operation_id: OperationId,
        outcome: DispatchReconciliationOutcome,
        receipt_digest: [u8; 32],
    ) -> Result<DispatchReconciliationReceipt, DispatchGateError> {
        let mut inner = self.lock()?;
        if let Some(existing) = inner.recent_reconciliations.get(&operation_id) {
            return if existing.outcome == outcome && existing.receipt_digest == receipt_digest {
                Ok(*existing)
            } else {
                Err(DispatchGateError::ReconciliationConflict)
            };
        }
        let record = inner
            .operations
            .get(&operation_id)
            .copied()
            .ok_or(DispatchGateError::UnknownOperationNotFound)?;
        let OperationState::Unknown { evidence_digest } = record.state else {
            return Err(DispatchGateError::UnknownOperationNotFound);
        };
        let receipt = DispatchReconciliationReceipt {
            operation_id,
            original_unknown_digest: evidence_digest,
            outcome,
            receipt_digest,
        };
        inner.operations.remove(&operation_id);
        inner.unknown_count = inner.unknown_count.saturating_sub(1);
        inner.recent_reconciliations.insert(operation_id, receipt);
        inner.reconciliation_order.push_back(operation_id);
        while inner.reconciliation_order.len() > MAX_RECENT_DISPATCH_RECONCILIATIONS {
            if let Some(expired) = inner.reconciliation_order.pop_front() {
                inner.recent_reconciliations.remove(&expired);
            }
        }
        inner.reconciled_total = inner.reconciled_total.saturating_add(1);
        Ok(receipt)
    }

    /// Reactivate after new external authority/consent is independently
    /// verified. No in-flight or UNKNOWN operation may remain.
    pub fn reactivate_after_regrant(
        &self,
        active_epoch: u64,
        evidence_digest: [u8; 32],
    ) -> Result<DispatchReactivationReceipt, DispatchGateError> {
        let mut inner = self.lock()?;
        if inner.phase == GatePhase::FailedClosed {
            return Err(DispatchGateError::GateFailedClosed);
        }
        if inner.phase != GatePhase::Revoked {
            return Err(DispatchGateError::NotRevoked);
        }
        if active_epoch <= inner.authority_epoch {
            return Err(DispatchGateError::NonMonotonicEpoch {
                current: inner.authority_epoch,
                requested: active_epoch,
            });
        }
        if inner
            .operations
            .values()
            .any(|record| matches!(record.state, OperationState::InFlight))
        {
            return Err(DispatchGateError::InFlightOutstanding);
        }
        if inner.unknown_count > 0 {
            return Err(DispatchGateError::UnknownOutcomeOutstanding);
        }
        let previous_epoch = inner.authority_epoch;
        inner.authority_epoch = active_epoch;
        inner.phase = GatePhase::Active;
        Ok(DispatchReactivationReceipt {
            session_fingerprint: inner.session_fingerprint,
            previous_epoch,
            active_epoch,
            evidence_digest,
        })
    }

    /// Return a bounded snapshot of local dispatch state.
    pub fn snapshot(&self) -> Result<DispatchGateSnapshot, DispatchGateError> {
        let inner = self.lock()?;
        let snapshot = DispatchGateSnapshot {
            session_fingerprint: inner.session_fingerprint,
            authority_epoch: inner.authority_epoch,
            active: inner.phase == GatePhase::Active,
            operation_count: inner.operations.len(),
            prepared_operations: inner.prepared_count,
            recovered_unattempted_operations: inner
                .operations
                .values()
                .filter(|record| matches!(record.state, OperationState::RecoveredNotAttempted))
                .count(),
            in_flight_operations: inner.in_flight_count,
            unknown_operations: inner.unknown_count,
            accepted_operations: inner.accepted_total,
            not_committed_operations: inner.not_committed_total,
            cancelled_before_dispatch: inner.cancelled_before_dispatch_total,
            reconciled_operations: inner.reconciled_total,
        };
        Ok(snapshot)
    }

    fn fail_closed(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.phase = GatePhase::FailedClosed;
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, DispatchInner>, DispatchGateError> {
        self.inner
            .lock()
            .map_err(|_| DispatchGateError::LockPoisoned)
    }
}

/// Test-only deterministic identity used by the isolated dispatch-gate
/// model. Production dispatch IDs come from the durable WAL and are never
/// regenerated by this module.
#[cfg(test)]
pub fn derive_dispatch_operation_id(
    session_fingerprint: [u8; 32],
    authority_epoch: u64,
    lane: M1Permission,
    direction: DispatchDirection,
    operation_sequence: u64,
    context_digest: [u8; 32],
) -> OperationId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"XENIA-ASYNC-DISPATCH-OPERATION-V1\0");
    hasher.update(&session_fingerprint);
    hasher.update(&authority_epoch.to_le_bytes());
    hasher.update(&[dispatch_permission_tag(lane), direction as u8]);
    hasher.update(&operation_sequence.to_le_bytes());
    hasher.update(&context_digest);
    let digest = hasher.finalize();
    let mut operation_id = [0; 16];
    operation_id.copy_from_slice(&digest.as_bytes()[..16]);
    OperationId(operation_id)
}

fn map_wal_capability_error(
    error: crate::operation_evidence_wal::DurableOperationJournalError,
) -> DispatchGateError {
    match error {
        crate::operation_evidence_wal::DurableOperationJournalError::DispatchCapabilityConsumed => {
            DispatchGateError::DuplicateOperation
        }
        _ => DispatchGateError::StaleWalAdmission,
    }
}

fn dispatch_request_from_snapshot(
    snapshot: OperationSnapshot,
    journal_instance_id: [u8; 16],
) -> Result<DispatchRequest, DispatchGateError> {
    let authority_epoch = snapshot
        .context
        .authority_epoch
        .ok_or(DispatchGateError::InvalidRecoveryState)?;
    let direction = match snapshot.context.direction {
        EvidenceDirection::HostToViewer => DispatchDirection::HostToViewer,
        EvidenceDirection::ViewerToHost => DispatchDirection::ViewerToHost,
    };
    Ok(DispatchRequest {
        operation_id: snapshot.operation_id,
        operation_sequence: snapshot.operation_sequence,
        session_fingerprint: snapshot.context.session_fingerprint,
        lane: snapshot.context.lane,
        direction,
        context_digest: snapshot.context.digest(),
        authority_epoch,
        admission_snapshot: snapshot,
        journal_instance_id,
    })
}

#[cfg(test)]
fn dispatch_permission_tag(permission: M1Permission) -> u8 {
    match permission {
        M1Permission::StreamFrame => 1,
        M1Permission::StreamTelemetry => 2,
        M1Permission::StreamAudio => 3,
        M1Permission::InjectInput => 4,
        M1Permission::ReadHostClipboard => 5,
        M1Permission::WriteHostClipboard => 6,
        M1Permission::SendFileToViewer => 7,
        M1Permission::ReceiveFileFromViewer => 8,
    }
}

fn abandoned_guard_digest(request: &DispatchRequest) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"XENIA-ASYNC-DISPATCH-GUARD-DROPPED-V1\0");
    hasher.update(&request.operation_id.0);
    hasher.update(&request.session_fingerprint);
    hasher.update(&request.context_digest);
    hasher.update(&request.authority_epoch.to_le_bytes());
    hasher.update(&request.operation_sequence.to_le_bytes());
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate() -> TransportDispatchGate {
        TransportDispatchGate::new([1; 32], 7)
            .unwrap_or_else(|error| panic!("gate construction failed: {error:?}"))
    }

    fn request(id: u8) -> DispatchRequest {
        let session_fingerprint = [1; 32];
        let lane = M1Permission::StreamFrame;
        let direction = DispatchDirection::HostToViewer;
        let context_digest = [id.wrapping_add(20); 32];
        let authority_epoch = 7;
        let operation_sequence = u64::from(id);
        DispatchRequest {
            operation_id: derive_dispatch_operation_id(
                session_fingerprint,
                authority_epoch,
                lane,
                direction,
                operation_sequence,
                context_digest,
            ),
            operation_sequence,
            session_fingerprint,
            lane,
            direction,
            context_digest,
            authority_epoch,
            journal_instance_id: [0; 16],
        }
    }

    fn temp_wal_path() -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "xenia-dispatch-identity-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&directory)
            .unwrap_or_else(|error| panic!("create dispatch identity test directory: {error}"));
        directory.join("operations.wal")
    }

    fn wal_context(
        session_fingerprint: [u8; 32],
        authority_epoch: u64,
        lane: M1Permission,
        direction: EvidenceDirection,
    ) -> crate::operation_evidence::OperationContext {
        crate::operation_evidence::OperationContext {
            session_fingerprint,
            lane,
            direction,
            resource_digest: [0x31; 32],
            consent_reference_digest: [0x32; 32],
            policy_digest: [0x33; 32],
            authority_commitment_digest: Some([0x34; 32]),
            authority_epoch: Some(authority_epoch),
        }
    }

    fn cleanup_wal_path(path: &std::path::Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn durable_attempt_is_synced_before_dispatch_guard_is_returned() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x47; 32];
        let operation_id = OperationId([0xE1; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 506).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x91; 32],
            )
            .unwrap();
        let capability = journal.verified_admission(operation_id).unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            journal.verified_projection().unwrap(),
        )
        .unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, capability)
            .unwrap();

        let guard = gate
            .begin_dispatch_after_durable_attempt(
                &mut journal,
                permit,
                2,
                [0x92; 32],
                3,
                [0x93; 32],
            )
            .unwrap();

        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            OperationState::Attempted
        );
        assert_eq!(gate.snapshot().unwrap().in_flight_operations, 1);
        // In this test the local transport adapter is the designated owner
        // boundary, so its accepted-send receipt records local Committed only.
        // It still does not assert peer receipt or application observation.
        let _receipt = guard
            .accepted_by_transport_with_wal(&mut journal, 4, [0x94; 32])
            .unwrap();
        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            OperationState::Committed
        );
        assert_eq!(gate.snapshot().unwrap().accepted_operations, 1);
        assert_eq!(gate.snapshot().unwrap().in_flight_operations, 0);

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn failed_commit_receipt_persistence_keeps_transport_outcome_unknown() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x4E; 32];
        let operation_id = OperationId([0xE8; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 513).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0xD8; 32],
            )
            .unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            journal.verified_projection().unwrap(),
        )
        .unwrap();
        let capability = journal.verified_admission(operation_id).unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, capability)
            .unwrap();
        let guard = gate
            .begin_dispatch_after_durable_attempt(
                &mut journal,
                permit,
                2,
                [0xD9; 32],
                3,
                [0xDA; 32],
            )
            .unwrap();

        // The transport owner already returned success, but the WAL append
        // is rejected before persistence (monotonic clock regression).
        // The consumed guard's Drop must retain UNKNOWN in memory, while
        // replay of the durable Attempted prefix must also recover UNKNOWN.
        assert!(matches!(
            guard.accepted_by_transport_with_wal(&mut journal, 1, [0xDB; 32]),
            Err(DurableDispatchOutcomeError::Journal(
                crate::operation_evidence_wal::DurableOperationJournalError::ClockRegression {
                    previous: 3,
                    observed: 1,
                }
            ))
        ));
        assert!(!journal.is_poisoned());
        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            OperationState::Attempted
        );
        assert_eq!(gate.snapshot().unwrap().unknown_operations, 1);

        drop(journal);
        let reopened =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 513).unwrap();
        assert_eq!(
            reopened.snapshot(operation_id).unwrap().state,
            OperationState::Unknown
        );
        drop(reopened);
        cleanup_wal_path(&path);
    }

    #[test]
    fn unknown_outcome_is_synced_before_gate_unknown_resolution() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x4A; 32];
        let operation_id = OperationId([0xE4; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 509).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0xC1; 32],
            )
            .unwrap();
        let capability = journal.verified_admission(operation_id).unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            journal.verified_projection().unwrap(),
        )
        .unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, capability)
            .unwrap();
        let guard = gate
            .begin_dispatch_after_durable_attempt(
                &mut journal,
                permit,
                2,
                [0xC2; 32],
                3,
                [0xC3; 32],
            )
            .unwrap();

        let receipt = guard
            .mark_unknown_with_wal(&mut journal, 4, [0xC4; 32])
            .unwrap();
        assert_eq!(receipt.outcome, TransportDispatchOutcome::Unknown);
        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            OperationState::Unknown
        );
        assert_eq!(gate.snapshot().unwrap().unknown_operations, 1);

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn definitive_not_committed_is_synced_before_gate_barrier_is_cleared() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x4B; 32];
        let operation_id = OperationId([0xE5; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 510).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0xD1; 32],
            )
            .unwrap();
        let capability = journal.verified_admission(operation_id).unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            journal.verified_projection().unwrap(),
        )
        .unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, capability)
            .unwrap();
        let guard = gate
            .begin_dispatch_after_durable_attempt(
                &mut journal,
                permit,
                2,
                [0xD2; 32],
                3,
                [0xD3; 32],
            )
            .unwrap();

        let receipt = guard
            .not_committed_with_wal(&mut journal, 4, [0xD4; 32])
            .unwrap();
        assert_eq!(receipt.outcome, TransportDispatchOutcome::NotCommitted);
        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            OperationState::NotCommitted
        );
        assert_eq!(gate.snapshot().unwrap().not_committed_operations, 1);
        assert_eq!(gate.snapshot().unwrap().in_flight_operations, 0);

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn failed_not_committed_compensation_poisoned_gate_and_requires_recovery() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x4F; 32];
        let operation_id = OperationId([0xE8; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 512).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0xF1; 32],
            )
            .unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            journal.verified_projection().unwrap(),
        )
        .unwrap();
        let token = journal.verified_admission(operation_id).unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, token)
            .unwrap();

        // Revoke wins before begin_dispatch. Attempted sync succeeds; the
        // compensation NotCommitted append is then fault-injected to fail.
        gate.revoke(8, [0xF2; 32]).unwrap();
        journal.fail_wal_append_after_for_test(1);
        assert!(matches!(
            gate.begin_dispatch_after_durable_attempt(
                &mut journal,
                permit,
                2,
                [0xF3; 32],
                3,
                [0xF4; 32],
            ),
            Err(DurableDispatchStartError::NotCommittedPersistence { .. })
        ));
        assert!(journal.is_poisoned());
        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            OperationState::Attempted
        );
        assert!(!gate.snapshot().unwrap().active);
        let another = OperationId([0xE9; 16]);
        journal
            .admit(
                another,
                2,
                wal_context(
                    session_fingerprint,
                    8,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                4,
                [0xF5; 32],
            )
            .unwrap_err();

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn failed_unknown_wal_write_leaves_dispatch_gate_unknown() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x4C; 32];
        let operation_id = OperationId([0xE6; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 511).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0xE1; 32],
            )
            .unwrap();
        let capability = journal.verified_admission(operation_id).unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            journal.verified_projection().unwrap(),
        )
        .unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, capability)
            .unwrap();
        let guard = gate
            .begin_dispatch_after_durable_attempt(
                &mut journal,
                permit,
                2,
                [0xE2; 32],
                3,
                [0xE3; 32],
            )
            .unwrap();

        // Regressing the WAL clock makes the durable UNKNOWN append fail.
        // Since self is consumed, Drop must retain the in-memory UNKNOWN barrier.
        assert!(matches!(
            guard.mark_unknown_with_wal(&mut journal, 1, [0xE4; 32]),
            Err(DurableDispatchOutcomeError::Journal(_))
        ));
        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            OperationState::Attempted
        );
        assert_eq!(gate.snapshot().unwrap().unknown_operations, 1);
        assert!(
            !journal.is_poisoned(),
            "a pre-append clock rejection does not poison a healthy WAL writer"
        );

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn mismatched_journal_cannot_advance_a_permit_attempt() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let permit_path = temp_wal_path();
        let wrong_path = temp_wal_path();
        let session_fingerprint = [0x4D; 32];
        let operation_id = OperationId([0xE7; 16]);
        let mut permit_journal =
            DurableOperationEvidenceJournal::open(&permit_path, session_fingerprint, 512).unwrap();
        let mut wrong_journal =
            DurableOperationEvidenceJournal::open(&wrong_path, session_fingerprint, 512).unwrap();
        permit_journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0xF1; 32],
            )
            .unwrap();
        wrong_journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::WriteHostClipboard,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0xF4; 32],
            )
            .unwrap();

        let capability = permit_journal.verified_admission(operation_id).unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            permit_journal.verified_projection().unwrap(),
        )
        .unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut permit_journal, capability)
            .unwrap();

        assert!(matches!(
            gate.begin_dispatch_after_durable_attempt(
                &mut wrong_journal,
                permit,
                2,
                [0xF2; 32],
                3,
                [0xF3; 32],
            ),
            Err(DurableDispatchStartError::Journal(_))
        ));
        assert_eq!(
            permit_journal.snapshot(operation_id).unwrap().state,
            OperationState::Admitted
        );
        assert_eq!(
            wrong_journal.snapshot(operation_id).unwrap().state,
            OperationState::Admitted
        );
        assert_eq!(gate.snapshot().unwrap().in_flight_operations, 0);
        assert_eq!(gate.snapshot().unwrap().prepared_operations, 0);

        drop(permit_journal);
        drop(wrong_journal);
        cleanup_wal_path(&permit_path);
        cleanup_wal_path(&wrong_path);
    }

    #[test]
    fn cancel_prepared_with_wal_releases_the_capability_for_safe_reprepare() {
        use crate::operation_evidence::{OperationDirection, OperationId};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x47; 32];
        let operation_id = OperationId([0xD5; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 506).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x91; 32],
            )
            .unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            journal.verified_projection().unwrap(),
        )
        .unwrap();
        let first_token = journal.verified_admission(operation_id).unwrap();
        let first_permit = gate
            .prepare_after_verified_admission(&mut journal, first_token)
            .unwrap();

        gate.cancel_prepared_with_wal(&mut journal, first_permit)
            .unwrap();
        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            EvidenceState::Admitted
        );
        assert_eq!(gate.snapshot().unwrap().prepared_operations, 0);

        let second_token = journal.verified_admission(operation_id).unwrap();
        let second_permit = gate
            .prepare_after_verified_admission(&mut journal, second_token)
            .unwrap();
        let guard = gate
            .begin_dispatch_after_durable_attempt(
                &mut journal,
                second_permit,
                2,
                [0x92; 32],
                3,
                [0x93; 32],
            )
            .unwrap();
        guard
            .mark_unknown_with_wal(&mut journal, 4, [0x94; 32])
            .unwrap();

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn preappend_attempt_error_releases_capability_for_retry() {
        use crate::operation_evidence::{OperationDirection, OperationId};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x48; 32];
        let operation_id = OperationId([0xD6; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 507).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                5,
                [0xA1; 32],
            )
            .unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            journal.verified_projection().unwrap(),
        )
        .unwrap();

        let first_token = journal.verified_admission(operation_id).unwrap();
        let first_permit = gate
            .prepare_after_verified_admission(&mut journal, first_token)
            .unwrap();
        assert!(matches!(
            gate.begin_dispatch_after_durable_attempt(
                &mut journal,
                first_permit,
                4,
                [0xA2; 32],
                6,
                [0xA3; 32],
            ),
            Err(DurableDispatchStartError::Journal(
                crate::operation_evidence_wal::DurableOperationJournalError::ClockRegression {
                    previous: 5,
                    observed: 4,
                }
            ))
        ));
        assert!(!journal.is_poisoned());
        assert_eq!(
            journal.snapshot(operation_id).unwrap().state,
            EvidenceState::Admitted
        );

        let retry_token = journal.verified_admission(operation_id).unwrap();
        let retry_permit = gate
            .prepare_after_verified_admission(&mut journal, retry_token)
            .unwrap();
        let guard = gate
            .begin_dispatch_after_durable_attempt(
                &mut journal,
                retry_permit,
                6,
                [0xA4; 32],
                7,
                [0xA5; 32],
            )
            .unwrap();
        guard
            .mark_unknown_with_wal(&mut journal, 8, [0xA6; 32])
            .unwrap();

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn byte_identical_second_journal_instance_cannot_replace_the_issuing_writer() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let original_path = temp_wal_path();
        let substitute_path = temp_wal_path();
        let session_fingerprint = [0x49; 32];
        let operation_id = OperationId([0xD7; 16]);
        let context = wal_context(
            session_fingerprint,
            7,
            M1Permission::InjectInput,
            OperationDirection::ViewerToHost,
        );
        let mut original =
            DurableOperationEvidenceJournal::open(&original_path, session_fingerprint, 508)
                .unwrap();
        let mut substitute =
            DurableOperationEvidenceJournal::open(&substitute_path, session_fingerprint, 508)
                .unwrap();
        original
            .admit(operation_id, 1, context, 1, [0xB1; 32])
            .unwrap();
        substitute
            .admit(operation_id, 1, context, 1, [0xB1; 32])
            .unwrap();

        let token = original.verified_admission(operation_id).unwrap();
        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            original.verified_projection().unwrap(),
        )
        .unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut original, token)
            .unwrap();

        assert!(matches!(
            gate.begin_dispatch_after_durable_attempt(
                &mut substitute,
                permit,
                2,
                [0xB2; 32],
                3,
                [0xB3; 32],
            ),
            Err(DurableDispatchStartError::Gate(
                DispatchGateError::JournalInstanceMismatch
            ))
        ));
        assert_eq!(
            original.snapshot(operation_id).unwrap().state,
            OperationState::Admitted
        );
        assert_eq!(
            substitute.snapshot(operation_id).unwrap().state,
            OperationState::Admitted
        );
        assert_eq!(gate.snapshot().unwrap().active, false);
        let blocked_token = original.verified_admission(operation_id).unwrap();
        assert!(matches!(
            gate.prepare_after_verified_admission(&mut original, blocked_token),
            Err(DispatchGateError::GateFailedClosed)
        ));

        drop(original);
        drop(substitute);
        cleanup_wal_path(&original_path);
        cleanup_wal_path(&substitute_path);
    }

    #[test]
    fn dispatch_preserves_the_exact_wal_operation_id() {
        use crate::operation_evidence::{OperationDirection, OperationId};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x41; 32];
        let operation_id = OperationId([0xA7; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 500).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x51; 32],
            )
            .unwrap();

        let verified = journal.verified_admission(operation_id).unwrap();
        let gate = TransportDispatchGate::new(session_fingerprint, 7).unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, verified)
            .unwrap();
        assert_eq!(permit.request.operation_id, operation_id);

        let guard = gate.begin_dispatch(permit).unwrap();
        let receipt = guard.accepted_by_transport([0x52; 32]).unwrap();
        assert_eq!(receipt.operation_id, operation_id);
        assert_ne!(
            receipt.operation_id,
            derive_dispatch_operation_id(
                session_fingerprint,
                7,
                M1Permission::InjectInput,
                DispatchDirection::ViewerToHost,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                )
                .digest(),
            ),
            "the gate must not silently replace the persisted WAL identity"
        );
        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn verified_projection_restores_wal_ids_and_unknown_barrier() {
        use crate::operation_evidence::{OperationDirection, OperationId, OperationState};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x42; 32];
        let admitted_id = OperationId([0xB1; 16]);
        let unknown_id = OperationId([0xB2; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 501).unwrap();
        journal
            .admit(
                admitted_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x61; 32],
            )
            .unwrap();
        journal
            .admit(
                unknown_id,
                2,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::WriteHostClipboard,
                    OperationDirection::ViewerToHost,
                ),
                2,
                [0x62; 32],
            )
            .unwrap();
        journal.mark_attempted(unknown_id, 3, [0x63; 32]).unwrap();
        journal.mark_unknown(unknown_id, 4, [0x64; 32]).unwrap();

        let projection = journal.verified_projection().unwrap();
        assert_eq!(projection.snapshots().len(), 2);
        assert_eq!(projection.snapshots()[0].operation_id, admitted_id);
        assert_eq!(projection.snapshots()[1].operation_id, unknown_id);
        assert_eq!(projection.snapshots()[1].state, OperationState::Unknown);

        let gate = TransportDispatchGate::restore_from_verified_projection(
            session_fingerprint,
            7,
            projection,
        )
        .unwrap();
        let state = gate.snapshot().unwrap();
        assert_eq!(state.last_admitted_sequence, Some(2));
        assert_eq!(state.recovered_unattempted_operations, 1);
        assert_eq!(state.unknown_operations, 1);

        let token = journal.verified_admission(admitted_id).unwrap();
        assert_eq!(
            gate.prepare_after_verified_admission(&mut journal, token)
                .err(),
            Some(DispatchGateError::UnknownOutcomeOutstanding),
            "UNKNOWN from the same verified WAL must dominate unattempted recovery"
        );

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn unrelated_wal_append_does_not_invalidate_admission_capability() {
        use crate::operation_evidence::{OperationDirection, OperationId};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x45; 32];
        let first_id = OperationId([0xD2; 16]);
        let second_id = OperationId([0xD3; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 504).unwrap();
        journal
            .admit(
                first_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x83; 32],
            )
            .unwrap();
        let capability = journal.verified_admission(first_id).unwrap();

        // Advance the WAL head with a sibling operation. The first operation
        // and its admission event are unchanged, so its capability stays live.
        journal
            .admit(
                second_id,
                2,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::WriteHostClipboard,
                    OperationDirection::ViewerToHost,
                ),
                2,
                [0x84; 32],
            )
            .unwrap();

        let gate = TransportDispatchGate::new(session_fingerprint, 7).unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, capability)
            .unwrap();
        assert_eq!(permit.request.operation_id, first_id);
        drop(permit);
        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn separately_minted_capabilities_cannot_prepare_same_operation_twice() {
        use crate::operation_evidence::{OperationDirection, OperationId};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x46; 32];
        let operation_id = OperationId([0xD4; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 505).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x85; 32],
            )
            .unwrap();

        // The journal can mint a second capability for the same still-Admitted
        // snapshot, but the gate's one-shot operation table must reject it.
        let first = journal.verified_admission(operation_id).unwrap();
        let second = journal.verified_admission(operation_id).unwrap();
        let gate = TransportDispatchGate::new(session_fingerprint, 7).unwrap();
        let permit = gate
            .prepare_after_verified_admission(&mut journal, first)
            .unwrap();
        assert_eq!(
            gate.prepare_after_verified_admission(&mut journal, second)
                .err(),
            Some(DispatchGateError::DuplicateOperation)
        );
        drop(permit);
        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn one_wal_capability_cannot_be_consumed_by_two_gate_instances() {
        use crate::operation_evidence::{OperationDirection, OperationId};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x47; 32];
        let operation_id = OperationId([0xD5; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 506).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x86; 32],
            )
            .unwrap();

        // Two token values may be minted while the WAL state is still
        // Admitted, but the journal will let only one gate consume the ID.
        let first = journal.verified_admission(operation_id).unwrap();
        let second = journal.verified_admission(operation_id).unwrap();
        let first_gate = TransportDispatchGate::new(session_fingerprint, 7).unwrap();
        let second_gate = TransportDispatchGate::new(session_fingerprint, 7).unwrap();

        let permit = first_gate
            .prepare_after_verified_admission(&mut journal, first)
            .unwrap();
        assert_eq!(
            second_gate
                .prepare_after_verified_admission(&mut journal, second)
                .err(),
            Some(DispatchGateError::DuplicateOperation)
        );

        drop(permit);
        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn stale_admission_capability_is_rejected_after_wal_attempt() {
        use crate::operation_evidence::{OperationDirection, OperationId};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x44; 32];
        let operation_id = OperationId([0xD1; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 503).unwrap();
        journal
            .admit(
                operation_id,
                1,
                wal_context(
                    session_fingerprint,
                    7,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x81; 32],
            )
            .unwrap();
        let stale_capability = journal.verified_admission(operation_id).unwrap();
        journal.mark_attempted(operation_id, 2, [0x82; 32]).unwrap();

        let gate = TransportDispatchGate::new(session_fingerprint, 7).unwrap();
        assert_eq!(
            gate.prepare_after_verified_admission(&mut journal, stale_capability)
                .err(),
            Some(DispatchGateError::StaleWalAdmission),
            "a capability minted before Attempted must not be usable after the WAL advances"
        );

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn verified_projection_rejects_stale_admission_epoch() {
        use crate::operation_evidence::{OperationDirection, OperationId};
        use crate::operation_evidence_wal::DurableOperationEvidenceJournal;

        let path = temp_wal_path();
        let session_fingerprint = [0x43; 32];
        let stale_id = OperationId([0xC1; 16]);
        let mut journal =
            DurableOperationEvidenceJournal::open(&path, session_fingerprint, 502).unwrap();
        journal
            .admit(
                stale_id,
                1,
                wal_context(
                    session_fingerprint,
                    6,
                    M1Permission::InjectInput,
                    OperationDirection::ViewerToHost,
                ),
                1,
                [0x71; 32],
            )
            .unwrap();
        let projection = journal.verified_projection().unwrap();

        assert!(matches!(
            TransportDispatchGate::restore_from_verified_projection(
                session_fingerprint,
                7,
                projection,
            ),
            Err(DispatchGateError::AuthorityEpochMismatch {
                current: 7,
                requested: 6,
            })
        ));

        drop(journal);
        cleanup_wal_path(&path);
    }

    #[test]
    fn dropped_prepared_permit_is_cancelled_without_unknown() {
        let gate = gate();
        let permit = gate
            .prepare_after_admission(request(1))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        drop(permit);
        let snapshot = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(snapshot.prepared_operations, 0);
        assert_eq!(snapshot.cancelled_before_dispatch, 1);
        assert_eq!(snapshot.unknown_operations, 0);
    }

    #[test]
    fn revoke_before_dispatch_rejects_prepared_permit() {
        let gate = gate();
        let permit = gate
            .prepare_after_admission(request(2))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        let receipt = gate
            .revoke(8, [8; 32])
            .unwrap_or_else(|error| panic!("revoke failed: {error:?}"));
        assert!(receipt.in_flight_operations.is_empty());
        assert_eq!(
            gate.begin_dispatch(permit).err(),
            Some(DispatchGateError::Revoked)
        );
        let snapshot = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(snapshot.in_flight_operations, 0);
        assert_eq!(snapshot.cancelled_before_dispatch, 1);
    }

    #[test]
    fn dispatch_admitted_before_revoke_may_finish_after_revoke() {
        let gate = gate();
        let permit = gate
            .prepare_after_admission(request(3))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        let guard = gate
            .begin_dispatch(permit)
            .unwrap_or_else(|error| panic!("dispatch admission failed: {error:?}"));
        let revoked = gate
            .revoke(8, [9; 32])
            .unwrap_or_else(|error| panic!("revoke failed: {error:?}"));
        assert_eq!(revoked.in_flight_operations, vec![request(3).operation_id]);

        let send_receipt = guard
            .accepted_by_transport([10; 32])
            .unwrap_or_else(|error| panic!("transport receipt failed: {error:?}"));
        assert_eq!(
            send_receipt.outcome,
            TransportDispatchOutcome::AcceptedByTransport
        );
        let snapshot = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(snapshot.in_flight_operations, 0);
        assert_eq!(snapshot.accepted_operations, 1);
        assert!(!snapshot.active);
    }

    #[test]
    fn dropped_in_flight_guard_becomes_unknown_and_blocks_new_dispatch() {
        let gate = gate();
        let permit = gate
            .prepare_after_admission(request(4))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        let guard = gate
            .begin_dispatch(permit)
            .unwrap_or_else(|error| panic!("dispatch admission failed: {error:?}"));
        drop(guard);
        assert_eq!(
            gate.prepare_after_admission(request(5)).err(),
            Some(DispatchGateError::UnknownOutcomeOutstanding)
        );
        assert_eq!(
            gate.snapshot()
                .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"))
                .unknown_operations,
            1
        );
        let reconciled = gate
            .reconcile_unknown(
                request(4).operation_id,
                DispatchReconciliationOutcome::NotDispatched,
                [11; 32],
            )
            .unwrap_or_else(|error| panic!("reconciliation failed: {error:?}"));
        assert_eq!(
            reconciled.outcome,
            DispatchReconciliationOutcome::NotDispatched
        );
        assert!(
            gate.prepare_after_admission(request(5)).is_ok(),
            "verified reconciliation should release the admission fence"
        );
    }

    #[test]
    fn repeated_same_reconciliation_is_idempotent_and_conflict_fails() {
        let gate = gate();
        let permit = gate
            .prepare_after_admission(request(6))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        drop(
            gate.begin_dispatch(permit)
                .unwrap_or_else(|error| panic!("dispatch admission failed: {error:?}")),
        );
        let first = gate
            .reconcile_unknown(
                request(6).operation_id,
                DispatchReconciliationOutcome::TransportAccepted,
                [12; 32],
            )
            .unwrap_or_else(|error| panic!("reconciliation failed: {error:?}"));
        assert_eq!(
            gate.reconcile_unknown(
                request(6).operation_id,
                DispatchReconciliationOutcome::TransportAccepted,
                [12; 32],
            )
            .unwrap_or_else(|error| panic!("idempotent reconciliation failed: {error:?}")),
            first
        );
        assert_eq!(
            gate.reconcile_unknown(
                request(6).operation_id,
                DispatchReconciliationOutcome::NotDispatched,
                [13; 32],
            ),
            Err(DispatchGateError::ReconciliationConflict)
        );
    }

    #[test]
    fn revocation_does_not_reactivate_while_send_is_unknown() {
        let gate = gate();
        let permit = gate
            .prepare_after_admission(request(7))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        let guard = gate
            .begin_dispatch(permit)
            .unwrap_or_else(|error| panic!("dispatch admission failed: {error:?}"));
        let revoked = gate
            .revoke(8, [14; 32])
            .unwrap_or_else(|error| panic!("revoke failed: {error:?}"));
        assert_eq!(revoked.in_flight_operations, vec![request(7).operation_id]);
        drop(guard);
        assert_eq!(
            gate.reactivate_after_regrant(9, [15; 32]),
            Err(DispatchGateError::UnknownOutcomeOutstanding)
        );
        gate.reconcile_unknown(
            request(7).operation_id,
            DispatchReconciliationOutcome::NotDispatched,
            [16; 32],
        )
        .unwrap_or_else(|error| panic!("reconciliation failed: {error:?}"));
        let reactivated = gate
            .reactivate_after_regrant(9, [17; 32])
            .unwrap_or_else(|error| panic!("reactivation failed: {error:?}"));
        assert_eq!(reactivated.active_epoch, 9);
    }

    #[test]
    fn in_flight_send_must_resolve_before_reactivation() {
        let gate = gate();
        let permit = gate
            .prepare_after_admission(request(8))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        let guard = gate
            .begin_dispatch(permit)
            .unwrap_or_else(|error| panic!("dispatch admission failed: {error:?}"));
        gate.revoke(8, [18; 32])
            .unwrap_or_else(|error| panic!("revoke failed: {error:?}"));
        assert_eq!(
            gate.reactivate_after_regrant(9, [19; 32]),
            Err(DispatchGateError::InFlightOutstanding)
        );
        guard
            .accepted_by_transport([20; 32])
            .unwrap_or_else(|error| panic!("send completion failed: {error:?}"));
        assert!(gate.reactivate_after_regrant(9, [21; 32]).is_ok());
    }

    #[test]
    fn duplicate_operation_identity_cannot_receive_another_permit() {
        let gate = gate();
        let permit = gate
            .prepare_after_admission(request(9))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        assert_eq!(
            gate.prepare_after_admission(request(9)).err(),
            Some(DispatchGateError::DuplicateOperation)
        );
        drop(permit);
    }

    #[test]
    fn foreign_gate_permit_is_rejected() {
        let first = gate();
        let second = gate();
        let permit = first
            .prepare_after_admission(request(10))
            .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
        assert_eq!(
            second.begin_dispatch(permit).err(),
            Some(DispatchGateError::ForeignPermit)
        );
    }

    #[test]
    fn request_session_and_epoch_are_checked() {
        let gate = gate();
        let mut wrong_session = request(11);
        wrong_session.session_fingerprint = [99; 32];
        assert_eq!(
            gate.prepare_after_admission(wrong_session).err(),
            Some(DispatchGateError::SessionMismatch)
        );
        let mut wrong_epoch = request(12);
        wrong_epoch.authority_epoch = 8;
        assert_eq!(
            gate.prepare_after_admission(wrong_epoch).err(),
            Some(DispatchGateError::AuthorityEpochMismatch {
                current: 7,
                requested: 8,
            })
        );
    }

    #[test]
    fn completed_dispatches_do_not_consume_outstanding_capacity() {
        let gate = gate();
        for id in 1_u64..=10_000 {
            let context_digest = [id.to_le_bytes()[0]; 32];
            let operation_id = derive_dispatch_operation_id(
                [1; 32],
                7,
                M1Permission::StreamFrame,
                DispatchDirection::HostToViewer,
                id,
                context_digest,
            );
            let request = DispatchRequest {
                operation_id,
                operation_sequence: id,
                session_fingerprint: [1; 32],
                lane: M1Permission::StreamFrame,
                direction: DispatchDirection::HostToViewer,
                context_digest,
                authority_epoch: 7,
                journal_instance_id: [0; 16],
            };
            let permit = gate
                .prepare_after_admission(request)
                .unwrap_or_else(|error| panic!("prepare {id} failed: {error:?}"));
            gate.begin_dispatch(permit)
                .unwrap_or_else(|error| panic!("dispatch {id} failed: {error:?}"))
                .accepted_by_transport([id.to_le_bytes()[0]; 32])
                .unwrap_or_else(|error| panic!("completion {id} failed: {error:?}"));
        }
        let snapshot = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(snapshot.operation_count, 0);
        assert_eq!(snapshot.accepted_operations, 10_000);
        assert_eq!(snapshot.unknown_operations, 0);
    }

    #[test]
    fn completed_operation_sequence_cannot_be_replayed() {
        let gate = gate();
        let request = request(12);
        gate.begin_dispatch(
            gate.prepare_after_admission(request)
                .unwrap_or_else(|error| panic!("prepare failed: {error:?}")),
        )
        .unwrap_or_else(|error| panic!("dispatch admission failed: {error:?}"))
        .accepted_by_transport([12; 32])
        .unwrap_or_else(|error| panic!("completion failed: {error:?}"));

        assert_eq!(
            gate.prepare_after_admission(request).err(),
            Some(DispatchGateError::NonMonotonicOperationSequence {
                previous: 12,
                observed: 12,
            })
        );
    }

    #[test]
    fn operation_identity_binds_sequence_epoch_lane_and_context() {
        let gate = gate();
        let mut forged = request(13);
        forged.context_digest = [250; 32];
        assert_eq!(
            gate.prepare_after_admission(forged).err(),
            Some(DispatchGateError::OperationIdentityMismatch)
        );
    }

    #[test]
    fn outstanding_dispatch_capacity_is_strictly_bounded() {
        let gate = gate();
        let mut permits = Vec::with_capacity(MAX_OUTSTANDING_ASYNC_DISPATCHES);
        for sequence in 1..=MAX_OUTSTANDING_ASYNC_DISPATCHES as u64 {
            let context_digest = [sequence.to_le_bytes()[0]; 32];
            let operation_id = derive_dispatch_operation_id(
                [1; 32],
                7,
                M1Permission::StreamFrame,
                DispatchDirection::HostToViewer,
                sequence,
                context_digest,
            );
            permits.push(
                gate.prepare_after_admission(DispatchRequest {
                    operation_id,
                    operation_sequence: sequence,
                    session_fingerprint: [1; 32],
                    lane: M1Permission::StreamFrame,
                    direction: DispatchDirection::HostToViewer,
                    context_digest,
                    authority_epoch: 7,
                    journal_instance_id: [0; 16],
                })
                .unwrap_or_else(|error| panic!("prepare {sequence} failed: {error:?}")),
            );
        }
        let next_sequence = MAX_OUTSTANDING_ASYNC_DISPATCHES as u64 + 1;
        let context_digest = [next_sequence.to_le_bytes()[0]; 32];
        assert_eq!(
            gate.prepare_after_admission(DispatchRequest {
                operation_id: derive_dispatch_operation_id(
                    [1; 32],
                    7,
                    M1Permission::StreamFrame,
                    DispatchDirection::HostToViewer,
                    next_sequence,
                    context_digest,
                ),
                operation_sequence: next_sequence,
                session_fingerprint: [1; 32],
                lane: M1Permission::StreamFrame,
                direction: DispatchDirection::HostToViewer,
                context_digest,
                authority_epoch: 7,
                journal_instance_id: [0; 16],
            })
            .err(),
            Some(DispatchGateError::OperationCapacityFull)
        );
        drop(permits);
        let snapshot = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(snapshot.operation_count, 0);
        assert_eq!(
            snapshot.cancelled_before_dispatch,
            MAX_OUTSTANDING_ASYNC_DISPATCHES
        );
    }

    #[test]
    fn restore_uses_durable_sequence_and_reinstates_unknown_barrier() {
        let unknown_request = request(12);
        let gate = TransportDispatchGate::restore(
            [1; 32],
            7,
            DispatchRecoveryState {
                last_admitted_sequence: Some(42),
                unresolved_unknowns: vec![RecoveredUnknownDispatch {
                    request: unknown_request,
                    evidence_digest: [40; 32],
                }],
                unattempted: Vec::new(),
            },
        )
        .unwrap_or_else(|error| panic!("restore failed: {error:?}"));
        assert_eq!(
            gate.prepare_after_admission(request(42)).err(),
            Some(DispatchGateError::UnknownOutcomeOutstanding)
        );
        let snapshot = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(snapshot.unknown_operations, 1);
        assert_eq!(snapshot.operation_count, 1);

        gate.reconcile_unknown(
            unknown_request.operation_id,
            DispatchReconciliationOutcome::NotDispatched,
            [41; 32],
        )
        .unwrap_or_else(|error| panic!("reconciliation failed: {error:?}"));
        assert_eq!(
            gate.prepare_after_admission(request(42)).err(),
            Some(DispatchGateError::NonMonotonicOperationSequence {
                previous: 42,
                observed: 42,
            })
        );
        assert!(gate.prepare_after_admission(request(43)).is_ok());
    }

    #[test]
    fn restore_resumes_unattempted_operation_with_the_same_identity() {
        let resumed_request = request(42);
        let gate = TransportDispatchGate::restore(
            [1; 32],
            7,
            DispatchRecoveryState {
                last_admitted_sequence: Some(42),
                unresolved_unknowns: Vec::new(),
                unattempted: vec![RecoveredUnattemptedDispatch {
                    request: resumed_request,
                }],
            },
        )
        .unwrap_or_else(|error| panic!("restore failed: {error:?}"));
        let restored = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(restored.operation_count, 1);
        assert_eq!(restored.recovered_unattempted_operations, 1);
        assert_eq!(restored.unknown_operations, 0);

        let permit = gate
            .prepare_after_admission(resumed_request)
            .unwrap_or_else(|error| panic!("same-identity resume failed: {error:?}"));
        let prepared = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(prepared.prepared_operations, 1);
        assert_eq!(prepared.recovered_unattempted_operations, 0);

        let guard = gate
            .begin_dispatch(permit)
            .unwrap_or_else(|error| panic!("begin failed: {error:?}"));
        let receipt = guard
            .accepted_by_transport([43; 32])
            .unwrap_or_else(|error| panic!("completion failed: {error:?}"));
        assert_eq!(receipt.operation_id, resumed_request.operation_id);
        let completed = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(completed.operation_count, 0);
        assert_eq!(completed.accepted_operations, 1);
        assert_eq!(
            gate.prepare_after_admission(resumed_request).err(),
            Some(DispatchGateError::NonMonotonicOperationSequence {
                previous: 42,
                observed: 42,
            })
        );
    }

    #[test]
    fn restore_rejects_unattempted_admission_from_an_old_authority_epoch() {
        let mut stale = request(42);
        stale.authority_epoch = 6;
        stale.operation_id = derive_dispatch_operation_id(
            stale.session_fingerprint,
            stale.authority_epoch,
            stale.lane,
            stale.direction,
            stale.operation_sequence,
            stale.context_digest,
        );
        assert_eq!(
            TransportDispatchGate::restore(
                [1; 32],
                7,
                DispatchRecoveryState {
                    last_admitted_sequence: Some(42),
                    unresolved_unknowns: Vec::new(),
                    unattempted: vec![RecoveredUnattemptedDispatch { request: stale }],
                },
            )
            .err(),
            Some(DispatchGateError::InvalidRecoveryState)
        );
    }

    #[test]
    fn restored_unknown_barrier_blocks_recovered_unattempted_operations() {
        let unknown_request = request(41);
        let unattempted_request = request(42);
        let gate = TransportDispatchGate::restore(
            [1; 32],
            7,
            DispatchRecoveryState {
                last_admitted_sequence: Some(42),
                unresolved_unknowns: vec![RecoveredUnknownDispatch {
                    request: unknown_request,
                    evidence_digest: [40; 32],
                }],
                unattempted: vec![RecoveredUnattemptedDispatch {
                    request: unattempted_request,
                }],
            },
        )
        .unwrap_or_else(|error| panic!("restore failed: {error:?}"));
        assert_eq!(
            gate.prepare_after_admission(unattempted_request).err(),
            Some(DispatchGateError::UnknownOutcomeOutstanding)
        );
    }

    #[test]
    fn revocation_cancels_recovered_unattempted_admissions() {
        let unattempted_request = request(42);
        let gate = TransportDispatchGate::restore(
            [1; 32],
            7,
            DispatchRecoveryState {
                last_admitted_sequence: Some(42),
                unresolved_unknowns: Vec::new(),
                unattempted: vec![RecoveredUnattemptedDispatch {
                    request: unattempted_request,
                }],
            },
        )
        .unwrap_or_else(|error| panic!("restore failed: {error:?}"));
        gate.revoke(8, [44; 32])
            .unwrap_or_else(|error| panic!("revoke failed: {error:?}"));
        let revoked = gate
            .snapshot()
            .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
        assert_eq!(revoked.recovered_unattempted_operations, 0);
        assert_eq!(revoked.operation_count, 0);
        assert_eq!(revoked.cancelled_before_dispatch, 1);
        gate.reactivate_after_regrant(9, [45; 32])
            .unwrap_or_else(|error| panic!("regrant failed: {error:?}"));
        assert!(
            gate.snapshot()
                .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"))
                .active
        );
    }

    #[test]
    fn restore_rejects_duplicate_identity_across_recovery_projections() {
        let duplicate = request(42);
        assert_eq!(
            TransportDispatchGate::restore(
                [1; 32],
                7,
                DispatchRecoveryState {
                    last_admitted_sequence: Some(42),
                    unresolved_unknowns: vec![RecoveredUnknownDispatch {
                        request: duplicate,
                        evidence_digest: [40; 32],
                    }],
                    unattempted: vec![RecoveredUnattemptedDispatch { request: duplicate }],
                },
            )
            .err(),
            Some(DispatchGateError::InvalidRecoveryState)
        );
    }

    #[test]
    fn restore_rejects_unknowns_not_bound_to_recovered_wal() {
        let mut forged = request(12);
        forged.context_digest = [200; 32];
        assert_eq!(
            TransportDispatchGate::restore(
                [1; 32],
                7,
                DispatchRecoveryState {
                    last_admitted_sequence: Some(42),
                    unresolved_unknowns: vec![RecoveredUnknownDispatch {
                        request: forged,
                        evidence_digest: [40; 32],
                    }],
                    unattempted: Vec::new(),
                },
            )
            .err(),
            Some(DispatchGateError::InvalidRecoveryState)
        );
    }

    #[test]
    fn revoke_and_begin_dispatch_have_one_linearization_winner() {
        use std::sync::Barrier;
        use std::thread;

        for id in 20_u8..52 {
            let gate = Arc::new(gate());
            let operation_id = request(id).operation_id;
            let permit = gate
                .prepare_after_admission(request(id))
                .unwrap_or_else(|error| panic!("prepare failed: {error:?}"));
            let barrier = Arc::new(Barrier::new(3));

            let dispatch_gate = Arc::clone(&gate);
            let dispatch_barrier = Arc::clone(&barrier);
            let dispatch = thread::spawn(move || {
                dispatch_barrier.wait();
                match dispatch_gate.begin_dispatch(permit) {
                    Ok(guard) => {
                        guard
                            .accepted_by_transport([id.wrapping_add(40); 32])
                            .unwrap_or_else(|error| panic!("completion failed: {error:?}"));
                        true
                    }
                    Err(DispatchGateError::Revoked) => false,
                    Err(error) => panic!("unexpected dispatch result: {error:?}"),
                }
            });

            let revoke_gate = Arc::clone(&gate);
            let revoke_barrier = Arc::clone(&barrier);
            let revoke = thread::spawn(move || {
                revoke_barrier.wait();
                revoke_gate
                    .revoke(8, [id.wrapping_add(60); 32])
                    .unwrap_or_else(|error| panic!("revoke failed: {error:?}"))
            });

            barrier.wait();
            let dispatch_won = dispatch
                .join()
                .unwrap_or_else(|_| panic!("dispatch thread panicked"));
            let revoke_receipt = revoke
                .join()
                .unwrap_or_else(|_| panic!("revoke thread panicked"));
            let was_in_flight_at_revoke =
                revoke_receipt.in_flight_operations.contains(&operation_id);
            let snapshot = gate
                .snapshot()
                .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));

            if dispatch_won {
                assert!(
                    was_in_flight_at_revoke || snapshot.accepted_operations == 1,
                    "a pre-revoke dispatch must be either in-flight at revoke or already accepted"
                );
            } else {
                assert!(!was_in_flight_at_revoke);
                assert_eq!(snapshot.cancelled_before_dispatch, 1);
                assert_eq!(snapshot.accepted_operations, 0);
            }
        }
    }
    #[test]
    fn loom_exhaustively_checks_dispatch_revoke_and_completion_order() {
        loom::model(|| {
            use loom::sync::mpsc;
            use loom::sync::{Arc, Mutex};
            use loom::thread;

            #[derive(Default)]
            struct ModelState {
                active: bool,
                prepared: bool,
                in_flight: bool,
                accepted: bool,
                cancelled: bool,
                revoke_saw_in_flight: bool,
            }

            let state = Arc::new(Mutex::new(ModelState {
                active: true,
                prepared: true,
                ..ModelState::default()
            }));
            let (completion_tx, completion_rx) = mpsc::channel();

            let dispatch_state = Arc::clone(&state);
            let dispatch = thread::spawn(move || {
                let admitted = {
                    let mut state = dispatch_state
                        .lock()
                        .unwrap_or_else(|_| panic!("model lock poisoned"));
                    if state.active && state.prepared {
                        state.prepared = false;
                        state.in_flight = true;
                        true
                    } else {
                        false
                    }
                };
                completion_tx
                    .send(admitted)
                    .unwrap_or_else(|_| panic!("completion signal failed"));
                admitted
            });

            let finish_state = Arc::clone(&state);
            let finish = thread::spawn(move || {
                let admitted = completion_rx
                    .recv()
                    .unwrap_or_else(|_| panic!("dispatch completion signal missing"));
                if admitted {
                    let mut state = finish_state
                        .lock()
                        .unwrap_or_else(|_| panic!("model lock poisoned"));
                    if state.in_flight {
                        state.in_flight = false;
                        state.accepted = true;
                    }
                }
            });

            let revoke_state = Arc::clone(&state);
            let revoke = thread::spawn(move || {
                let mut state = revoke_state
                    .lock()
                    .unwrap_or_else(|_| panic!("model lock poisoned"));
                state.active = false;
                if state.prepared {
                    state.prepared = false;
                    state.cancelled = true;
                }
                if state.in_flight {
                    state.revoke_saw_in_flight = true;
                }
            });

            let dispatch_admitted = dispatch
                .join()
                .unwrap_or_else(|_| panic!("model dispatch thread panicked"));
            finish
                .join()
                .unwrap_or_else(|_| panic!("model finish thread panicked"));
            revoke
                .join()
                .unwrap_or_else(|_| panic!("model revoke thread panicked"));

            let state = state
                .lock()
                .unwrap_or_else(|_| panic!("model lock poisoned"));
            assert!(!state.in_flight);
            if dispatch_admitted {
                assert!(
                    state.revoke_saw_in_flight || state.accepted,
                    "an admitted send must be either in flight at revoke or already accepted"
                );
                assert!(!state.cancelled);
            } else {
                assert!(state.cancelled);
                assert!(!state.accepted);
                assert!(!state.revoke_saw_in_flight);
            }
        });
    }
}
