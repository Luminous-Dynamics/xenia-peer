// Copyright (c) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deterministic, test-only reference model for the effect-evidence lifecycle.
//!
//! This is deliberately a small executable oracle, not a production WAL,
//! transport, authorization engine, or proof of filesystem durability. It
//! establishes replayable semantics that later adapters must match.

use std::collections::{BTreeMap, HashMap};

use xenia_peer_core::operation_evidence::OperationId;

fn operation_id(value: u128) -> OperationId {
    OperationId(value.to_be_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Admitted,
    Attempted,
    InFlight,
    NotCommitted,
    Unknown,
    TransportAccepted,
    PeerReceived,
    ApplicationObserved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnerOutcome {
    Unknown,
    TransportAccepted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalRecord {
    Admitted {
        id: OperationId,
        authority_epoch: u64,
        context_digest: [u8; 32],
    },
    Attempted {
        id: OperationId,
    },
    NotCommitted {
        id: OperationId,
    },
    OwnerOutcome {
        id: OperationId,
        outcome: OwnerOutcome,
    },
    PeerReceived {
        id: OperationId,
    },
    ApplicationObserved {
        id: OperationId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimEvent {
    Admit {
        id: OperationId,
        authority_epoch: u64,
        context_digest: [u8; 32],
    },
    Attempt {
        id: OperationId,
    },
    BeginDispatch {
        id: OperationId,
    },
    Revoke {
        next_epoch: u64,
    },
    PartialWrite {
        id: OperationId,
    },
    TransportAccepted {
        id: OperationId,
    },
    PeerReceipt {
        id: OperationId,
    },
    ApplicationObserved {
        id: OperationId,
    },
    CrashRestart,
    Retry {
        id: OperationId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimError {
    UnknownOperation,
    OperationIdentityMismatch,
    InvalidTransition,
    StaleAuthorityEpoch,
    NonMonotonicAuthorityEpoch,
    UnknownCannotRetry,
    CorruptJournal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Operation {
    authority_epoch: u64,
    context_digest: [u8; 32],
    stage: Stage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OperationSummary {
    stage: Option<Stage>,
    effect_invocations: u32,
    peer_received: bool,
    application_observed: bool,
    durable_record_count: usize,
}

struct Simulation {
    active_authority_epoch: u64,
    durable_wal: Vec<WalRecord>,
    operations: HashMap<OperationId, Operation>,
    // The invocation counter belongs to the external effect-owner oracle, not
    // the simulated process. It therefore survives CrashRestart.
    effect_invocations: HashMap<OperationId, u32>,
}

impl Simulation {
    fn new(active_authority_epoch: u64) -> Self {
        Self {
            active_authority_epoch,
            durable_wal: Vec::new(),
            operations: HashMap::new(),
            effect_invocations: HashMap::new(),
        }
    }

    fn append(&mut self, record: WalRecord) -> Result<(), SimError> {
        self.apply_record(&record)?;
        self.durable_wal.push(record);
        Ok(())
    }

    fn apply_record(&mut self, record: &WalRecord) -> Result<(), SimError> {
        match *record {
            WalRecord::Admitted {
                id,
                authority_epoch,
                context_digest,
            } => {
                if self.operations.contains_key(&id) {
                    return Err(SimError::OperationIdentityMismatch);
                }
                self.operations.insert(
                    id,
                    Operation {
                        authority_epoch,
                        context_digest,
                        stage: Stage::Admitted,
                    },
                );
            }
            WalRecord::Attempted { id } => {
                let operation = self
                    .operations
                    .get_mut(&id)
                    .ok_or(SimError::UnknownOperation)?;
                if operation.stage != Stage::Admitted {
                    return Err(SimError::InvalidTransition);
                }
                operation.stage = Stage::Attempted;
            }
            WalRecord::NotCommitted { id } => {
                let operation = self
                    .operations
                    .get_mut(&id)
                    .ok_or(SimError::UnknownOperation)?;
                if !matches!(operation.stage, Stage::Admitted | Stage::Attempted) {
                    return Err(SimError::InvalidTransition);
                }
                operation.stage = Stage::NotCommitted;
            }
            WalRecord::OwnerOutcome { id, outcome } => {
                let operation = self
                    .operations
                    .get_mut(&id)
                    .ok_or(SimError::UnknownOperation)?;
                if !matches!(operation.stage, Stage::InFlight | Stage::Attempted) {
                    return Err(SimError::InvalidTransition);
                }
                operation.stage = match outcome {
                    OwnerOutcome::Unknown => Stage::Unknown,
                    OwnerOutcome::TransportAccepted => Stage::TransportAccepted,
                };
            }
            WalRecord::PeerReceived { id } => {
                let operation = self
                    .operations
                    .get_mut(&id)
                    .ok_or(SimError::UnknownOperation)?;
                if operation.stage != Stage::TransportAccepted {
                    return Err(SimError::InvalidTransition);
                }
                operation.stage = Stage::PeerReceived;
            }
            WalRecord::ApplicationObserved { id } => {
                let operation = self
                    .operations
                    .get_mut(&id)
                    .ok_or(SimError::UnknownOperation)?;
                if operation.stage != Stage::PeerReceived {
                    return Err(SimError::InvalidTransition);
                }
                operation.stage = Stage::ApplicationObserved;
            }
        }
        Ok(())
    }

    fn admit(
        &mut self,
        id: OperationId,
        authority_epoch: u64,
        context_digest: [u8; 32],
    ) -> Result<(), SimError> {
        if let Some(existing) = self.operations.get(&id) {
            return if existing.authority_epoch == authority_epoch
                && existing.context_digest == context_digest
            {
                // Same ID + same full context is idempotent.
                Ok(())
            } else {
                Err(SimError::OperationIdentityMismatch)
            };
        }
        if authority_epoch != self.active_authority_epoch {
            return Err(SimError::StaleAuthorityEpoch);
        }
        self.append(WalRecord::Admitted {
            id,
            authority_epoch,
            context_digest,
        })
    }

    fn attempt(&mut self, id: OperationId) -> Result<(), SimError> {
        let operation = self.operations.get(&id).ok_or(SimError::UnknownOperation)?;
        if operation.stage != Stage::Admitted {
            return Err(SimError::InvalidTransition);
        }
        if operation.authority_epoch != self.active_authority_epoch {
            self.append(WalRecord::NotCommitted { id })?;
            return Err(SimError::StaleAuthorityEpoch);
        }
        self.append(WalRecord::Attempted { id })
    }

    fn begin_dispatch(&mut self, id: OperationId) -> Result<(), SimError> {
        let operation = self.operations.get(&id).ok_or(SimError::UnknownOperation)?;
        if operation.stage != Stage::Attempted {
            return Err(SimError::InvalidTransition);
        }
        if operation.authority_epoch != self.active_authority_epoch {
            // The durable Attempted marker may precede a revoke that wins the
            // local dispatch-admission linearization point. Record no effect.
            self.append(WalRecord::NotCommitted { id })?;
            return Ok(());
        }
        self.operations
            .get_mut(&id)
            .expect("operation was just checked")
            .stage = Stage::InFlight;
        *self.effect_invocations.entry(id).or_insert(0) += 1;
        Ok(())
    }

    fn partial_write(&mut self, id: OperationId) -> Result<(), SimError> {
        self.append(WalRecord::OwnerOutcome {
            id,
            outcome: OwnerOutcome::Unknown,
        })
    }

    fn transport_accepted(&mut self, id: OperationId) -> Result<(), SimError> {
        self.append(WalRecord::OwnerOutcome {
            id,
            outcome: OwnerOutcome::TransportAccepted,
        })
    }

    fn peer_receipt(&mut self, id: OperationId) -> Result<(), SimError> {
        self.append(WalRecord::PeerReceived { id })
    }

    fn application_observed(&mut self, id: OperationId) -> Result<(), SimError> {
        self.append(WalRecord::ApplicationObserved { id })
    }

    fn revoke(&mut self, next_epoch: u64) -> Result<(), SimError> {
        if next_epoch <= self.active_authority_epoch {
            return Err(SimError::NonMonotonicAuthorityEpoch);
        }
        self.active_authority_epoch = next_epoch;
        Ok(())
    }

    fn crash_restart(&mut self) -> Result<(), SimError> {
        let durable_wal = self.durable_wal.clone();
        let external_effect_invocations = self.effect_invocations.clone();
        let active_authority_epoch = self.active_authority_epoch;

        let mut recovered = Self::new(active_authority_epoch);
        recovered.effect_invocations = external_effect_invocations;
        for record in &durable_wal {
            recovered.apply_record(record)?;
        }

        // Any durable Attempted without a durable owner result is ambiguous.
        // This includes a crash after Attempted sync but before begin_dispatch.
        // Persist the conservative UNKNOWN recovery event so subsequent
        // restarts replay the same terminal evidence rather than synthesizing
        // an in-memory-only state on every reopen.
        recovered.durable_wal = durable_wal;
        let unresolved_attempts = recovered
            .operations
            .iter()
            .filter_map(|(id, operation)| {
                (operation.stage == Stage::Attempted).then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in unresolved_attempts {
            recovered.append(WalRecord::OwnerOutcome {
                id,
                outcome: OwnerOutcome::Unknown,
            })?;
        }
        *self = recovered;
        Ok(())
    }

    fn retry(&self, id: OperationId) -> Result<(), SimError> {
        let operation = self.operations.get(&id).ok_or(SimError::UnknownOperation)?;
        match operation.stage {
            Stage::Unknown => Err(SimError::UnknownCannotRetry),
            Stage::Admitted if operation.authority_epoch == self.active_authority_epoch => {
                // Only the same not-yet-attempted identity can be resumed.
                Ok(())
            }
            Stage::Admitted => Err(SimError::StaleAuthorityEpoch),
            _ => Err(SimError::InvalidTransition),
        }
    }

    fn summary(&self, id: OperationId) -> OperationSummary {
        let operation = self.operations.get(&id);
        let stage = operation.map(|value| value.stage);
        OperationSummary {
            stage,
            effect_invocations: self.effect_invocations.get(&id).copied().unwrap_or(0),
            peer_received: matches!(
                stage,
                Some(Stage::PeerReceived | Stage::ApplicationObserved)
            ),
            application_observed: stage == Some(Stage::ApplicationObserved),
            durable_record_count: self
                .durable_wal
                .iter()
                .filter(|record| record_id(record) == id)
                .count(),
        }
    }

    fn apply(&mut self, event: SimEvent) -> Result<(), SimError> {
        match event {
            SimEvent::Admit {
                id,
                authority_epoch,
                context_digest,
            } => self.admit(id, authority_epoch, context_digest),
            SimEvent::Attempt { id } => self.attempt(id),
            SimEvent::BeginDispatch { id } => self.begin_dispatch(id),
            SimEvent::Revoke { next_epoch } => self.revoke(next_epoch),
            SimEvent::PartialWrite { id } => self.partial_write(id),
            SimEvent::TransportAccepted { id } => self.transport_accepted(id),
            SimEvent::PeerReceipt { id } => self.peer_receipt(id),
            SimEvent::ApplicationObserved { id } => self.application_observed(id),
            SimEvent::CrashRestart => self.crash_restart(),
            SimEvent::Retry { id } => self.retry(id),
        }
    }
}

fn record_id(record: &WalRecord) -> OperationId {
    match *record {
        WalRecord::Admitted { id, .. }
        | WalRecord::Attempted { id }
        | WalRecord::NotCommitted { id }
        | WalRecord::OwnerOutcome { id, .. }
        | WalRecord::PeerReceived { id }
        | WalRecord::ApplicationObserved { id } => id,
    }
}

#[derive(Default)]
struct Scheduler {
    events: BTreeMap<(u64, u64), SimEvent>,
    next_order: u64,
}

impl Scheduler {
    fn schedule(&mut self, tick: u64, event: SimEvent) {
        let order = self.next_order;
        self.next_order += 1;
        let previous = self.events.insert((tick, order), event);
        assert!(previous.is_none(), "scheduler key must be unique");
    }

    fn run(self, simulation: &mut Simulation) -> Vec<(u64, u64, SimEvent, Result<(), SimError>)> {
        self.events
            .into_iter()
            .map(|((tick, order), event)| {
                let result = simulation.apply(event);
                (tick, order, event, result)
            })
            .collect()
    }
}

fn next_random(state: &mut u64) -> u64 {
    // xorshift64*: deliberately tiny and stable; this is a schedule selector,
    // not a cryptographic PRNG or a production randomness source.
    let mut value = *state;
    value ^= value >> 12;
    value ^= value << 25;
    value ^= value >> 27;
    *state = value;
    value.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SeededReport {
    summary: OperationSummary,
    operation_contexts: Vec<(OperationId, u64, [u8; 32])>,
    operation_summaries: Vec<(OperationId, OperationSummary)>,
    trace: Vec<(u64, u64, SimEvent, Result<(), SimError>)>,
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn render_replay_artifact(
    seed: u64,
    report: &SeededReport,
    first_violated_invariant: &str,
) -> String {
    let commit = std::env::var("GITHUB_SHA")
        .or_else(|_| std::env::var("XENIA_TEST_COMMIT"))
        .unwrap_or_else(|_| "unknown-set-XENIA_TEST_COMMIT".to_owned());
    let mut artifact = String::new();
    artifact.push_str("schema=xenia-effect-lifecycle-replay-v1\n");
    artifact.push_str(&format!("commit={commit}\n"));
    artifact.push_str(&format!("seed={seed}\n"));
    artifact.push_str("initial_state=authority_epoch:1\n");
    for (operation_id, authority_epoch, context_digest) in &report.operation_contexts {
        artifact.push_str(&format!(
            "operation_id={} authority_epoch={} context_digest={}\n",
            hex_bytes(&operation_id.0),
            authority_epoch,
            hex_bytes(context_digest),
        ));
    }
    artifact.push_str(&format!(
        "first_violated_invariant={first_violated_invariant}\n"
    ));
    for (tick, order, event, result) in &report.trace {
        artifact.push_str(&format!(
            "event[{order}] tick={tick} event={event:?} result={result:?}\n"
        ));
    }
    artifact.push_str(&format!("final_state={:?}\n", report.operation_summaries));
    artifact
}

#[test]
fn replay_artifact_carries_commit_seed_initial_state_schedule_and_invariant() {
    let seed = 17;
    let report = run_seeded_trace(seed);
    let artifact = render_replay_artifact(seed, &report, "test-invariant");

    assert!(artifact.contains("schema=xenia-effect-lifecycle-replay-v1"));
    assert!(artifact.contains("commit="));
    assert!(artifact.contains("seed=17"));
    assert!(artifact.contains("initial_state=authority_epoch:1"));
    assert!(artifact.contains("operation_id="));
    assert!(artifact.contains("first_violated_invariant=test-invariant"));
    assert!(artifact.contains("event[0]"));
    assert!(artifact.contains("final_state="));
}

fn assert_replay_invariant(condition: bool, seed: u64, report: &SeededReport, invariant: &str) {
    if !condition {
        panic!("{}", render_replay_artifact(seed, report, invariant));
    }
}

fn run_seeded_trace(seed: u64) -> SeededReport {
    let id = operation_id(0x5845_4e49_4100_0000_0000_0000_0000_0001);
    let mut random_state = seed ^ 0x9E37_79B9_7F4A_7C15;
    if random_state == 0 {
        random_state = 1;
    }
    let begin_wins = next_random(&mut random_state) & 1 == 0;
    let owner_accepts = next_random(&mut random_state) & 1 == 0;
    let peer_receipt_arrives = next_random(&mut random_state) & 1 == 0;
    let application_observation_arrives = next_random(&mut random_state) & 1 == 0;

    let mut scheduler = Scheduler::default();
    scheduler.schedule(
        0,
        SimEvent::Admit {
            id,
            authority_epoch: 1,
            context_digest: [0xA5; 32],
        },
    );
    scheduler.schedule(1, SimEvent::Attempt { id });

    if begin_wins {
        // begin_dispatch is the local linearization point and wins this order.
        scheduler.schedule(2, SimEvent::BeginDispatch { id });
        scheduler.schedule(2, SimEvent::Revoke { next_epoch: 2 });
        if owner_accepts {
            scheduler.schedule(3, SimEvent::TransportAccepted { id });
            if peer_receipt_arrives {
                scheduler.schedule(4, SimEvent::PeerReceipt { id });
            }
            scheduler.schedule(5, SimEvent::CrashRestart);
            if peer_receipt_arrives && application_observation_arrives {
                scheduler.schedule(6, SimEvent::ApplicationObserved { id });
                scheduler.schedule(7, SimEvent::CrashRestart);
            }
        } else {
            scheduler.schedule(3, SimEvent::PartialWrite { id });
            scheduler.schedule(4, SimEvent::CrashRestart);
            scheduler.schedule(5, SimEvent::Retry { id });
        }
    } else {
        // Revocation wins; no protected effect may be invoked.
        scheduler.schedule(2, SimEvent::Revoke { next_epoch: 2 });
        scheduler.schedule(2, SimEvent::BeginDispatch { id });
        scheduler.schedule(3, SimEvent::CrashRestart);
    }

    let mut simulation = Simulation::new(1);
    let trace = scheduler.run(&mut simulation);
    let summary = simulation.summary(id);
    SeededReport {
        summary,
        operation_contexts: vec![(id, 1, [0xA5; 32])],
        operation_summaries: vec![(id, summary)],
        trace,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncFault {
    None,
    FailBeforeDurableCommit,
    FailAfterDurableCommit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JournalError {
    AppendFailed,
    SyncFailed,
}

#[derive(Default)]
struct FaultInjectableJournal {
    durable: Vec<WalRecord>,
    pending: Vec<WalRecord>,
    torn_tail: bool,
}

impl FaultInjectableJournal {
    fn append(&mut self, record: WalRecord, fail_append: bool) -> Result<(), JournalError> {
        if fail_append {
            return Err(JournalError::AppendFailed);
        }
        self.pending.push(record);
        Ok(())
    }

    fn sync(&mut self, fault: SyncFault) -> Result<(), JournalError> {
        match fault {
            SyncFault::None => {
                self.durable.append(&mut self.pending);
                Ok(())
            }
            SyncFault::FailBeforeDurableCommit => Err(JournalError::SyncFailed),
            SyncFault::FailAfterDurableCommit => {
                self.durable.append(&mut self.pending);
                Err(JournalError::SyncFailed)
            }
        }
    }

    fn append_and_sync(
        &mut self,
        record: WalRecord,
        fail_append: bool,
        sync_fault: SyncFault,
    ) -> Result<(), JournalError> {
        self.append(record, fail_append)?;
        self.sync(sync_fault)
    }

    fn crash(&mut self) {
        // Unsynced bytes are not assumed to survive a process/power failure.
        self.pending.clear();
    }

    fn replay(&self, active_authority_epoch: u64) -> Result<Simulation, SimError> {
        if self.torn_tail {
            return Err(SimError::CorruptJournal);
        }

        let mut recovered = Simulation::new(active_authority_epoch);
        for record in &self.durable {
            recovered.apply_record(record)?;
        }
        for operation in recovered.operations.values_mut() {
            if operation.stage == Stage::Attempted {
                operation.stage = Stage::Unknown;
            }
        }
        recovered.durable_wal = self.durable.clone();
        Ok(recovered)
    }

    fn durable_attempt_then_invoke(
        &mut self,
        id: OperationId,
        sync_fault: SyncFault,
        effect_invocations: &mut HashMap<OperationId, u32>,
    ) -> Result<(), JournalError> {
        self.append(WalRecord::Attempted { id }, false)?;
        // The external effect is never invoked unless the attempt marker's
        // sync reports success. A sync error is fail-closed even if the bytes
        // may in fact have reached stable storage.
        self.sync(sync_fault)?;
        *effect_invocations.entry(id).or_insert(0) += 1;
        Ok(())
    }
}

#[test]
fn wal_append_failure_never_admits_or_invokes_an_effect() {
    let id = operation_id(8);
    let mut journal = FaultInjectableJournal::default();

    assert_eq!(
        journal.append_and_sync(
            WalRecord::Admitted {
                id,
                authority_epoch: 1,
                context_digest: [8; 32],
            },
            true,
            SyncFault::None,
        ),
        Err(JournalError::AppendFailed)
    );
    journal.crash();

    let recovered = journal.replay(1).unwrap();
    assert_eq!(recovered.summary(id).stage, None);
    assert_eq!(recovered.summary(id).effect_invocations, 0);
}

#[test]
fn attempt_sync_failure_before_durable_commit_recovers_unattempted() {
    let id = operation_id(9);
    let mut journal = FaultInjectableJournal::default();
    let mut effect_invocations = HashMap::new();

    journal
        .append_and_sync(
            WalRecord::Admitted {
                id,
                authority_epoch: 1,
                context_digest: [9; 32],
            },
            false,
            SyncFault::None,
        )
        .unwrap();

    assert_eq!(
        journal.durable_attempt_then_invoke(
            id,
            SyncFault::FailBeforeDurableCommit,
            &mut effect_invocations,
        ),
        Err(JournalError::SyncFailed)
    );
    assert_eq!(effect_invocations.get(&id), None);

    journal.crash();
    let recovered = journal.replay(1).unwrap();
    assert_eq!(recovered.summary(id).stage, Some(Stage::Admitted));
    assert_eq!(recovered.retry(id), Ok(()));
}

#[test]
fn attempt_sync_error_after_durable_commit_is_conservative_unknown() {
    let id = operation_id(10);
    let mut journal = FaultInjectableJournal::default();
    let mut effect_invocations = BTreeMap::new();

    journal
        .append_and_sync(
            WalRecord::Admitted {
                id,
                authority_epoch: 1,
                context_digest: [10; 32],
            },
            false,
            SyncFault::None,
        )
        .unwrap();

    assert_eq!(
        journal.durable_attempt_then_invoke(
            id,
            SyncFault::FailAfterDurableCommit,
            &mut effect_invocations,
        ),
        Err(JournalError::SyncFailed)
    );
    assert_eq!(effect_invocations.get(&id), None);

    journal.crash();
    let recovered = journal.replay(1).unwrap();
    assert_eq!(recovered.summary(id).stage, Some(Stage::Unknown));
    assert_eq!(recovered.retry(id), Err(SimError::UnknownCannotRetry));
}

#[test]
fn successful_attempt_sync_is_the_only_path_to_effect_invocation() {
    let id = operation_id(11);
    let mut journal = FaultInjectableJournal::default();
    let mut effect_invocations = BTreeMap::new();

    journal
        .append_and_sync(
            WalRecord::Admitted {
                id,
                authority_epoch: 1,
                context_digest: [11; 32],
            },
            false,
            SyncFault::None,
        )
        .unwrap();
    journal
        .durable_attempt_then_invoke(id, SyncFault::None, &mut effect_invocations)
        .unwrap();

    assert_eq!(effect_invocations.get(&id), Some(&1));
    journal.crash();
    let recovered = journal.replay(1).unwrap();
    assert_eq!(recovered.summary(id).stage, Some(Stage::Unknown));
    assert_eq!(recovered.retry(id), Err(SimError::UnknownCannotRetry));
}

#[test]
fn torn_or_corrupt_journal_tail_fails_closed_during_replay() {
    let id = operation_id(12);
    let mut journal = FaultInjectableJournal::default();
    journal
        .append_and_sync(
            WalRecord::Admitted {
                id,
                authority_epoch: 1,
                context_digest: [12; 32],
            },
            false,
            SyncFault::None,
        )
        .unwrap();
    journal.torn_tail = true;

    assert_eq!(journal.replay(1).err(), Some(SimError::CorruptJournal));
}

#[test]
fn admitted_and_attempted_crash_states_recover_differently() {
    let id = operation_id(1);
    let mut simulation = Simulation::new(7);

    simulation.admit(id, 7, [1; 32]).unwrap();
    simulation.crash_restart().unwrap();
    assert_eq!(simulation.summary(id).stage, Some(Stage::Admitted));
    simulation.retry(id).unwrap(); // same durable ID, still-unattempted, same authority epoch

    simulation.attempt(id).unwrap();
    simulation.crash_restart().unwrap();
    assert_eq!(simulation.summary(id).stage, Some(Stage::Unknown));
    assert_eq!(simulation.summary(id).effect_invocations, 0);
}

#[test]
fn unknown_never_retries_and_does_not_duplicate_effects() {
    let id = operation_id(2);
    let mut simulation = Simulation::new(1);

    simulation.admit(id, 1, [2; 32]).unwrap();
    simulation.attempt(id).unwrap();
    simulation.begin_dispatch(id).unwrap();
    simulation.crash_restart().unwrap();

    assert_eq!(simulation.summary(id).stage, Some(Stage::Unknown));
    assert_eq!(simulation.retry(id), Err(SimError::UnknownCannotRetry));
    assert_eq!(simulation.summary(id).effect_invocations, 1);
}

#[test]
fn revoke_and_begin_dispatch_have_two_explicit_linearization_orders() {
    let id = operation_id(3);

    let mut begin_first = Simulation::new(1);
    begin_first.admit(id, 1, [3; 32]).unwrap();
    begin_first.attempt(id).unwrap();
    begin_first.begin_dispatch(id).unwrap();
    begin_first.revoke(2).unwrap();
    // An operation admitted before revocation may still resolve afterward.
    begin_first.partial_write(id).unwrap();
    assert_eq!(begin_first.summary(id).effect_invocations, 1);
    assert_eq!(begin_first.summary(id).stage, Some(Stage::Unknown));

    let mut revoke_first = Simulation::new(1);
    revoke_first.admit(id, 1, [3; 32]).unwrap();
    revoke_first.attempt(id).unwrap();
    revoke_first.revoke(2).unwrap();
    revoke_first.begin_dispatch(id).unwrap();
    assert_eq!(revoke_first.summary(id).effect_invocations, 0);
    assert_eq!(revoke_first.summary(id).stage, Some(Stage::NotCommitted));
}

#[test]
fn transport_acceptance_peer_receipt_and_application_observation_are_distinct() {
    let id = operation_id(4);
    let mut simulation = Simulation::new(1);

    simulation.admit(id, 1, [4; 32]).unwrap();
    simulation.attempt(id).unwrap();
    simulation.begin_dispatch(id).unwrap();
    simulation.transport_accepted(id).unwrap();

    let accepted = simulation.summary(id);
    assert_eq!(accepted.stage, Some(Stage::TransportAccepted));
    assert!(!accepted.peer_received);
    assert!(!accepted.application_observed);

    simulation.peer_receipt(id).unwrap();
    let received = simulation.summary(id);
    assert_eq!(received.stage, Some(Stage::PeerReceived));
    assert!(received.peer_received);
    assert!(!received.application_observed);

    simulation.application_observed(id).unwrap();
    let observed = simulation.summary(id);
    assert_eq!(observed.stage, Some(Stage::ApplicationObserved));
    assert!(observed.peer_received);
    assert!(observed.application_observed);
}

#[test]
fn durable_owner_and_peer_receipts_survive_restart_without_stage_promotion() {
    let id = operation_id(6);
    let mut simulation = Simulation::new(1);

    simulation.admit(id, 1, [6; 32]).unwrap();
    simulation.attempt(id).unwrap();
    simulation.begin_dispatch(id).unwrap();
    simulation.transport_accepted(id).unwrap();
    simulation.crash_restart().unwrap();

    assert_eq!(simulation.summary(id).stage, Some(Stage::TransportAccepted));
    assert!(!simulation.summary(id).peer_received);
    assert!(!simulation.summary(id).application_observed);

    simulation.peer_receipt(id).unwrap();
    simulation.crash_restart().unwrap();
    assert_eq!(simulation.summary(id).stage, Some(Stage::PeerReceived));
    assert!(simulation.summary(id).peer_received);
    assert!(!simulation.summary(id).application_observed);

    simulation.application_observed(id).unwrap();
    simulation.crash_restart().unwrap();
    assert_eq!(
        simulation.summary(id).stage,
        Some(Stage::ApplicationObserved)
    );
    assert!(simulation.summary(id).application_observed);
}

#[test]
fn recovered_unattempted_operation_cannot_resume_under_a_stale_authority_epoch() {
    let id = operation_id(7);
    let mut simulation = Simulation::new(1);

    simulation.admit(id, 1, [7; 32]).unwrap();
    simulation.crash_restart().unwrap();
    simulation.revoke(2).unwrap();

    assert_eq!(simulation.retry(id), Err(SimError::StaleAuthorityEpoch));
    assert_eq!(simulation.attempt(id), Err(SimError::StaleAuthorityEpoch));
    assert_eq!(simulation.summary(id).stage, Some(Stage::NotCommitted));
    assert_eq!(simulation.summary(id).effect_invocations, 0);
}

#[test]
fn stable_operation_id_is_idempotent_only_for_the_same_context() {
    let id = operation_id(5);
    let mut simulation = Simulation::new(1);

    simulation.admit(id, 1, [5; 32]).unwrap();
    let before = simulation.summary(id).durable_record_count;
    simulation.admit(id, 1, [5; 32]).unwrap();
    assert_eq!(simulation.summary(id).durable_record_count, before);
    assert_eq!(
        simulation.admit(id, 1, [6; 32]),
        Err(SimError::OperationIdentityMismatch)
    );
}

#[test]
fn seeded_campaign_reports_unique_schedule_shapes_not_only_seed_count() {
    let mut shape_counts = BTreeMap::<String, usize>::new();

    for seed in 0..1_024 {
        let report = run_seeded_trace(seed);
        let shape = report
            .trace
            .iter()
            .map(|(_, _, event, _)| format!("{event:?}"))
            .collect::<Vec<_>>()
            .join("|");
        *shape_counts.entry(shape).or_insert(0) += 1;
    }

    assert_eq!(shape_counts.len(), 5);
    let mut observed_counts = shape_counts.values().copied().collect::<Vec<_>>();
    observed_counts.sort_unstable();
    assert_eq!(observed_counts, vec![64, 64, 128, 256, 512]);
}

#[test]
fn seeded_fault_schedules_are_exactly_replayable_and_preserve_invariants() {
    let mut saw_unknown = false;
    let mut saw_not_committed = false;
    let mut saw_transport_accepted = false;
    let mut saw_peer_received = false;
    let mut saw_application_observed = false;

    for seed in 0..1_024 {
        let first = run_seeded_trace(seed);
        let replay = run_seeded_trace(seed);
        assert_replay_invariant(first == replay, seed, &first, "seeded_trace_replay_exact");

        match first.summary.stage {
            Some(Stage::Unknown) => {
                saw_unknown = true;
                assert_replay_invariant(
                    first.summary.effect_invocations == 1,
                    seed,
                    &first,
                    "unknown_operation_must_not_be_duplicated",
                );
                let retry_rejected = first.trace.iter().any(|(_, _, event, result)| {
                    matches!(event, SimEvent::Retry { .. })
                        && *result == Err(SimError::UnknownCannotRetry)
                });
                assert_replay_invariant(
                    retry_rejected,
                    seed,
                    &first,
                    "unknown_retry_must_be_rejected",
                );
            }
            Some(Stage::NotCommitted) => {
                saw_not_committed = true;
                assert_replay_invariant(
                    first.summary.effect_invocations == 0,
                    seed,
                    &first,
                    "revoke_wins_means_no_effect_invocation",
                );
            }
            Some(Stage::TransportAccepted) => {
                saw_transport_accepted = true;
                assert_replay_invariant(
                    first.summary.effect_invocations == 1,
                    seed,
                    &first,
                    "transport_accepted_operation_invoked_once",
                );
                assert_replay_invariant(
                    !first.summary.peer_received,
                    seed,
                    &first,
                    "transport_acceptance_must_not_imply_peer_receipt",
                );
                assert_replay_invariant(
                    !first.summary.application_observed,
                    seed,
                    &first,
                    "transport_acceptance_must_not_imply_application_observation",
                );
            }
            Some(Stage::PeerReceived) => {
                saw_peer_received = true;
                assert_replay_invariant(
                    first.summary.effect_invocations == 1,
                    seed,
                    &first,
                    "peer_received_operation_invoked_once",
                );
                assert_replay_invariant(
                    first.summary.peer_received,
                    seed,
                    &first,
                    "peer_receipt_preserved",
                );
                assert_replay_invariant(
                    !first.summary.application_observed,
                    seed,
                    &first,
                    "peer_receipt_must_not_imply_application_observation",
                );
            }
            Some(Stage::ApplicationObserved) => {
                saw_application_observed = true;
                assert_replay_invariant(
                    first.summary.effect_invocations == 1,
                    seed,
                    &first,
                    "application_observed_operation_invoked_once",
                );
                assert_replay_invariant(
                    first.summary.peer_received,
                    seed,
                    &first,
                    "application_observation_requires_peer_receipt",
                );
                assert_replay_invariant(
                    first.summary.application_observed,
                    seed,
                    &first,
                    "application_observation_preserved",
                );
            }
            other => panic!("seed {seed} ended in unexpected state: {other:?}"),
        }
    }

    assert!(
        saw_unknown,
        "campaign did not cover ambiguous owner outcome"
    );
    assert!(
        saw_not_committed,
        "campaign did not cover revoke-before-begin"
    );
    assert!(
        saw_transport_accepted,
        "campaign did not cover local transport acceptance"
    );
    assert!(saw_peer_received, "campaign did not cover peer receipt");
    assert!(
        saw_application_observed,
        "campaign did not cover application observation"
    );
}

// ---------------------------------------------------------------------------
// Independent reference model for opaque, WAL-backed admission capabilities.
// This deliberately models per-operation witness checks, not global WAL-head
// equality: sibling journal appends must not invalidate an unchanged admission.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ModelAdmissionCapability {
    operation_id: OperationId,
    authority_epoch: u64,
    context_digest: [u8; 32],
    admission_event_sequence: u64,
    journal_instance_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelCapabilityState {
    Admitted,
    Attempted,
    Unknown,
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ModelCapabilityOperation {
    authority_epoch: u64,
    context_digest: [u8; 32],
    admission_event_sequence: u64,
    state: ModelCapabilityState,
    permit_issued: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelCapabilityError {
    UnknownOperation,
    IdentityConflict,
    StaleAdmission,
    StaleAuthority,
    DuplicatePermit,
    NonMonotonicAuthority,
    WriterInstanceMismatch,
    GateFailedClosed,
}

#[derive(Default)]
struct ModelCapabilityJournal {
    active_authority_epoch: u64,
    next_event_sequence: u64,
    journal_instance_id: u64,
    failed_closed: bool,
    operations: HashMap<OperationId, ModelCapabilityOperation>,
}

impl ModelCapabilityJournal {
    fn new(active_authority_epoch: u64) -> Self {
        Self::new_with_instance(active_authority_epoch, 0)
    }

    fn new_with_instance(active_authority_epoch: u64, journal_instance_id: u64) -> Self {
        Self {
            active_authority_epoch,
            next_event_sequence: 1,
            journal_instance_id,
            failed_closed: false,
            operations: HashMap::new(),
        }
    }

    fn append_event(&mut self) -> u64 {
        let sequence = self.next_event_sequence;
        self.next_event_sequence += 1;
        sequence
    }

    fn admit(
        &mut self,
        operation_id: OperationId,
        authority_epoch: u64,
        context_digest: [u8; 32],
    ) -> Result<(), ModelCapabilityError> {
        if let Some(existing) = self.operations.get(&operation_id) {
            return if existing.authority_epoch == authority_epoch
                && existing.context_digest == context_digest
            {
                Ok(())
            } else {
                Err(ModelCapabilityError::IdentityConflict)
            };
        }
        if authority_epoch != self.active_authority_epoch {
            return Err(ModelCapabilityError::StaleAuthority);
        }
        let admission_event_sequence = self.append_event();
        self.operations.insert(
            operation_id,
            ModelCapabilityOperation {
                authority_epoch,
                context_digest,
                admission_event_sequence,
                state: ModelCapabilityState::Admitted,
                permit_issued: false,
            },
        );
        Ok(())
    }

    fn verified_admission(
        &self,
        operation_id: OperationId,
    ) -> Result<ModelAdmissionCapability, ModelCapabilityError> {
        let operation = self
            .operations
            .get(&operation_id)
            .ok_or(ModelCapabilityError::UnknownOperation)?;
        if operation.state != ModelCapabilityState::Admitted {
            return Err(ModelCapabilityError::StaleAdmission);
        }
        Ok(ModelAdmissionCapability {
            operation_id,
            authority_epoch: operation.authority_epoch,
            context_digest: operation.context_digest,
            admission_event_sequence: operation.admission_event_sequence,
            journal_instance_id: self.journal_instance_id,
        })
    }

    fn mark_attempted(&mut self, operation_id: OperationId) -> Result<(), ModelCapabilityError> {
        let operation = self
            .operations
            .get_mut(&operation_id)
            .ok_or(ModelCapabilityError::UnknownOperation)?;
        if operation.state != ModelCapabilityState::Admitted {
            return Err(ModelCapabilityError::StaleAdmission);
        }
        operation.state = ModelCapabilityState::Attempted;
        self.append_event();
        Ok(())
    }

    fn mark_unknown(&mut self, operation_id: OperationId) -> Result<(), ModelCapabilityError> {
        let operation = self
            .operations
            .get_mut(&operation_id)
            .ok_or(ModelCapabilityError::UnknownOperation)?;
        if operation.state != ModelCapabilityState::Attempted {
            return Err(ModelCapabilityError::StaleAdmission);
        }
        operation.state = ModelCapabilityState::Unknown;
        self.append_event();
        Ok(())
    }

    fn mark_terminal(&mut self, operation_id: OperationId) -> Result<(), ModelCapabilityError> {
        let operation = self
            .operations
            .get_mut(&operation_id)
            .ok_or(ModelCapabilityError::UnknownOperation)?;
        if !matches!(
            operation.state,
            ModelCapabilityState::Admitted | ModelCapabilityState::Attempted | ModelCapabilityState::Unknown
        ) {
            return Err(ModelCapabilityError::StaleAdmission);
        }
        operation.state = ModelCapabilityState::Terminal;
        self.append_event();
        Ok(())
    }

    fn append_unrelated_operation(
        &mut self,
        operation_id: OperationId,
        context_digest: [u8; 32],
    ) -> Result<(), ModelCapabilityError> {
        self.admit(operation_id, self.active_authority_epoch, context_digest)
    }

    fn prepare(
        &mut self,
        capability: ModelAdmissionCapability,
    ) -> Result<(), ModelCapabilityError> {
        self.prepare_with_writer(capability, self.journal_instance_id)
    }

    fn prepare_with_writer(
        &mut self,
        capability: ModelAdmissionCapability,
        presented_journal_instance_id: u64,
    ) -> Result<(), ModelCapabilityError> {
        if self.failed_closed {
            return Err(ModelCapabilityError::GateFailedClosed);
        }
        if presented_journal_instance_id != self.journal_instance_id
            || capability.journal_instance_id != self.journal_instance_id
        {
            return Err(ModelCapabilityError::WriterInstanceMismatch);
        }
        let active_authority_epoch = self.active_authority_epoch;
        let operation = self
            .operations
            .get_mut(&capability.operation_id)
            .ok_or(ModelCapabilityError::UnknownOperation)?;
        if operation.state != ModelCapabilityState::Admitted
            || operation.authority_epoch != capability.authority_epoch
            || operation.context_digest != capability.context_digest
            || operation.admission_event_sequence != capability.admission_event_sequence
        {
            return Err(ModelCapabilityError::StaleAdmission);
        }
        if capability.authority_epoch != active_authority_epoch {
            return Err(ModelCapabilityError::StaleAuthority);
        }
        if operation.permit_issued {
            return Err(ModelCapabilityError::DuplicatePermit);
        }
        operation.permit_issued = true;
        Ok(())
    }

    fn cancel_prepared(
        &mut self,
        capability: ModelAdmissionCapability,
    ) -> Result<(), ModelCapabilityError> {
        if self.failed_closed {
            return Err(ModelCapabilityError::GateFailedClosed);
        }
        if capability.journal_instance_id != self.journal_instance_id {
            return Err(ModelCapabilityError::WriterInstanceMismatch);
        }
        let operation = self
            .operations
            .get_mut(&capability.operation_id)
            .ok_or(ModelCapabilityError::UnknownOperation)?;
        if operation.state != ModelCapabilityState::Admitted
            || operation.authority_epoch != capability.authority_epoch
            || operation.context_digest != capability.context_digest
            || operation.admission_event_sequence != capability.admission_event_sequence
        {
            return Err(ModelCapabilityError::StaleAdmission);
        }
        operation.permit_issued = false;
        Ok(())
    }

    fn fail_not_committed_compensation(&mut self) {
        self.failed_closed = true;
    }

    fn revoke(&mut self, next_authority_epoch: u64) -> Result<(), ModelCapabilityError> {
        if next_authority_epoch <= self.active_authority_epoch {
            return Err(ModelCapabilityError::NonMonotonicAuthority);
        }
        self.active_authority_epoch = next_authority_epoch;
        self.append_event();
        Ok(())
    }
}

#[test]
fn unknown_and_terminal_operations_cannot_mint_or_reuse_admission_capabilities() {
    let unknown_id = operation_id(0xC00A);
    let terminal_id = operation_id(0xC00B);
    let mut journal = ModelCapabilityJournal::new(7);

    journal.admit(unknown_id, 7, [0xAA; 32]).unwrap();
    let unknown_capability = journal.verified_admission(unknown_id).unwrap();
    journal.mark_attempted(unknown_id).unwrap();
    journal.mark_unknown(unknown_id).unwrap();
    assert_eq!(
        journal.prepare(unknown_capability),
        Err(ModelCapabilityError::StaleAdmission)
    );
    assert_eq!(
        journal.verified_admission(unknown_id),
        Err(ModelCapabilityError::StaleAdmission)
    );

    journal.admit(terminal_id, 7, [0xAB; 32]).unwrap();
    let terminal_capability = journal.verified_admission(terminal_id).unwrap();
    journal.mark_terminal(terminal_id).unwrap();
    assert_eq!(
        journal.prepare(terminal_capability),
        Err(ModelCapabilityError::StaleAdmission)
    );
    assert_eq!(
        journal.verified_admission(terminal_id),
        Err(ModelCapabilityError::StaleAdmission)
    );
}

#[test]
fn capability_from_attempted_operation_is_stale() {
    let id = operation_id(0xC001);
    let mut journal = ModelCapabilityJournal::new(7);
    journal.admit(id, 7, [0xA1; 32]).unwrap();
    let capability = journal.verified_admission(id).unwrap();

    journal.mark_attempted(id).unwrap();

    assert_eq!(
        journal.prepare(capability),
        Err(ModelCapabilityError::StaleAdmission)
    );
}

#[test]
fn unrelated_wal_append_does_not_stale_an_admission_capability() {
    let first = operation_id(0xC002);
    let sibling = operation_id(0xC003);
    let mut journal = ModelCapabilityJournal::new(7);
    journal.admit(first, 7, [0xA2; 32]).unwrap();
    let capability = journal.verified_admission(first).unwrap();

    journal
        .append_unrelated_operation(sibling, [0xA3; 32])
        .unwrap();

    assert!(journal.prepare(capability).is_ok());
}

#[test]
fn two_capabilities_for_one_operation_still_produce_one_permit() {
    let id = operation_id(0xC004);
    let mut journal = ModelCapabilityJournal::new(7);
    journal.admit(id, 7, [0xA4; 32]).unwrap();
    let first = journal.verified_admission(id).unwrap();
    let second = journal.verified_admission(id).unwrap();

    assert!(journal.prepare(first).is_ok());
    assert_eq!(
        journal.prepare(second),
        Err(ModelCapabilityError::DuplicatePermit)
    );
}

#[test]
fn byte_identical_copied_journal_cannot_consume_foreign_admission_capability() {
    let operation_id = operation_id(0xC006);
    let mut original = ModelCapabilityJournal::new_with_instance(7, 101);
    let mut copied = ModelCapabilityJournal::new_with_instance(7, 202);
    original.admit(operation_id, 7, [0xA6; 32]).unwrap();
    copied.admit(operation_id, 7, [0xA6; 32]).unwrap();
    let capability = original.verified_admission(operation_id).unwrap();

    assert_eq!(
        copied.prepare_with_writer(capability, copied.journal_instance_id),
        Err(ModelCapabilityError::WriterInstanceMismatch)
    );
}

#[test]
fn explicit_pre_attempt_cancel_releases_same_operation_for_reprepare() {
    let operation_id = operation_id(0xC007);
    let mut journal = ModelCapabilityJournal::new_with_instance(7, 303);
    journal.admit(operation_id, 7, [0xA7; 32]).unwrap();
    let first = journal.verified_admission(operation_id).unwrap();

    assert!(journal.prepare(first).is_ok());
    journal.cancel_prepared(first).unwrap();

    let second = journal.verified_admission(operation_id).unwrap();
    assert_eq!(first.operation_id, second.operation_id);
    assert_eq!(first.admission_event_sequence, second.admission_event_sequence);
    assert!(journal.prepare(second).is_ok());
}

#[test]
fn failed_not_committed_compensation_blocks_gate_until_recovery() {
    let operation_id = operation_id(0xC008);
    let other_id = operation_id(0xC009);
    let mut journal = ModelCapabilityJournal::new_with_instance(7, 404);
    journal.admit(operation_id, 7, [0xA8; 32]).unwrap();
    let capability = journal.verified_admission(operation_id).unwrap();
    assert!(journal.prepare(capability).is_ok());

    journal.fail_not_committed_compensation();

    assert_eq!(
        journal.admit(other_id, 7, [0xA9; 32]),
        Err(ModelCapabilityError::GateFailedClosed)
    );
    assert_eq!(
        journal.prepare(capability),
        Err(ModelCapabilityError::GateFailedClosed)
    );
}

#[test]
fn authority_epoch_change_stales_an_unattempted_capability() {
    let id = operation_id(0xC005);
    let mut journal = ModelCapabilityJournal::new(7);
    journal.admit(id, 7, [0xA5; 32]).unwrap();
    let capability = journal.verified_admission(id).unwrap();

    journal.revoke(8).unwrap();

    assert_eq!(
        journal.prepare(capability),
        Err(ModelCapabilityError::StaleAuthority)
    );
}


// ---------------------------------------------------------------------------
// A3 independent-witness reference model. This is separate from the production
// journal-head capability implementation and intentionally models only the
// owner-invocation authorization boundary.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A3ModelOutcome {
    Committed,
    NotCommitted,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct A3AttemptCapability {
    operation_id: OperationId,
    context_digest: [u8; 32],
    attempt_event_sequence: u64,
    anchored_wal_sequence: u64,
    witness_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A3ModelError {
    NotAttempted,
    WitnessUnavailable,
    CompareAndSwapConflict,
    StaleCapability,
    CapabilityConsumed,
    UnknownCannotRetry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A3ModelStage {
    Admitted,
    Attempted,
    Unknown,
    Committed,
    NotCommitted,
}

struct A3WitnessModel {
    available: bool,
    generation: u64,
    anchored_wal_sequence: u64,
    anchored_operation: Option<OperationId>,
    anchored_attempt_event: Option<u64>,
}

struct A3EffectModel {
    operation_id: OperationId,
    context_digest: [u8; 32],
    stage: A3ModelStage,
    journal_sequence: u64,
    attempt_event_sequence: Option<u64>,
    witness: A3WitnessModel,
    capability_consumed: bool,
    owner_invocations: u32,
    owner_outcome: Option<A3ModelOutcome>,
}

impl A3EffectModel {
    fn new(operation_id: OperationId, context_digest: [u8; 32]) -> Self {
        Self {
            operation_id,
            context_digest,
            stage: A3ModelStage::Admitted,
            journal_sequence: 1,
            attempt_event_sequence: None,
            witness: A3WitnessModel {
                available: true,
                generation: 1,
                anchored_wal_sequence: 0,
                anchored_operation: None,
                anchored_attempt_event: None,
            },
            capability_consumed: false,
            owner_invocations: 0,
            owner_outcome: None,
        }
    }

    fn mark_attempted(&mut self) -> Result<(), A3ModelError> {
        if self.stage != A3ModelStage::Admitted {
            return Err(A3ModelError::NotAttempted);
        }
        self.journal_sequence += 1;
        self.attempt_event_sequence = Some(self.journal_sequence);
        self.stage = A3ModelStage::Attempted;
        Ok(())
    }

    fn anchor_attempted(
        &mut self,
        expected_witness_generation: u64,
    ) -> Result<A3AttemptCapability, A3ModelError> {
        if self.stage != A3ModelStage::Attempted {
            return Err(A3ModelError::NotAttempted);
        }
        if !self.witness.available {
            return Err(A3ModelError::WitnessUnavailable);
        }
        if expected_witness_generation != self.witness.generation {
            return Err(A3ModelError::CompareAndSwapConflict);
        }
        let attempt_event_sequence = self
            .attempt_event_sequence
            .ok_or(A3ModelError::NotAttempted)?;
        self.witness.generation += 1;
        self.witness.anchored_wal_sequence = self.journal_sequence;
        self.witness.anchored_operation = Some(self.operation_id);
        self.witness.anchored_attempt_event = Some(attempt_event_sequence);
        Ok(A3AttemptCapability {
            operation_id: self.operation_id,
            context_digest: self.context_digest,
            attempt_event_sequence,
            anchored_wal_sequence: self.journal_sequence,
            witness_generation: self.witness.generation,
        })
    }

    fn append_unrelated_record(&mut self) {
        self.journal_sequence += 1;
    }

    fn invoke_owner(
        &mut self,
        capability: A3AttemptCapability,
        owner_outcome: A3ModelOutcome,
    ) -> Result<(), A3ModelError> {
        if !self.witness.available {
            return Err(A3ModelError::WitnessUnavailable);
        }
        if self.witness.generation < capability.witness_generation
            || self.witness.anchored_wal_sequence < capability.anchored_wal_sequence
            || self.witness.anchored_operation != Some(capability.operation_id)
            || self.witness.anchored_attempt_event != Some(capability.attempt_event_sequence)
            || capability.operation_id != self.operation_id
            || capability.context_digest != self.context_digest
            || Some(capability.attempt_event_sequence) != self.attempt_event_sequence
            || self.stage != A3ModelStage::Attempted
        {
            return Err(A3ModelError::StaleCapability);
        }
        if self.capability_consumed {
            return Err(A3ModelError::CapabilityConsumed);
        }
        self.capability_consumed = true;
        self.owner_invocations += 1;
        self.owner_outcome = Some(owner_outcome);
        self.stage = match owner_outcome {
            A3ModelOutcome::Committed => A3ModelStage::Committed,
            A3ModelOutcome::NotCommitted => A3ModelStage::NotCommitted,
            A3ModelOutcome::Unknown => A3ModelStage::Unknown,
        };
        Ok(())
    }

    fn crash_and_reopen(&mut self) {
        // A process restart does not restore an in-memory owner permit.
        // Any interrupted Attempted owner boundary becomes UNKNOWN.
        if matches!(self.stage, A3ModelStage::Attempted) {
            self.stage = A3ModelStage::Unknown;
        }
        self.capability_consumed = true;
    }

    fn retry_unknown(&self) -> Result<(), A3ModelError> {
        if self.stage == A3ModelStage::Unknown {
            Err(A3ModelError::UnknownCannotRetry)
        } else {
            Ok(())
        }
    }
}

#[test]
fn a3_owner_requires_attempted_record_inside_witness_checkpoint() {
    let mut model = A3EffectModel::new(operation_id(0xA301), [0xA3; 32]);
    assert_eq!(
        model.anchor_attempted(1),
        Err(A3ModelError::NotAttempted)
    );
    model.mark_attempted().unwrap();
    let capability = model.anchor_attempted(1).unwrap();
    assert_eq!(capability.operation_id, model.operation_id);
    assert_eq!(capability.attempt_event_sequence, 2);
    assert_eq!(capability.anchored_wal_sequence, 2);
    assert_eq!(model.witness.generation, 2);
}

#[test]
fn a3_owner_is_not_invoked_when_attempt_suffix_is_unanchored() {
    let mut model = A3EffectModel::new(operation_id(0xA302), [0xA4; 32]);
    model.mark_attempted().unwrap();
    model.witness.available = false;
    let capability = model.anchor_attempted(1);
    assert_eq!(capability, Err(A3ModelError::WitnessUnavailable));
    assert_eq!(model.owner_invocations, 0);
}

#[test]
fn a3_owner_revalidates_live_witness_and_invokes_once() {
    let mut model = A3EffectModel::new(operation_id(0xA303), [0xA5; 32]);
    model.mark_attempted().unwrap();
    let capability = model.anchor_attempted(1).unwrap();
    // A sibling append advances the journal head but cannot invalidate this
    // exact operation's still-anchored Attempted record.
    model.append_unrelated_record();
    model
        .invoke_owner(capability, A3ModelOutcome::Committed)
        .unwrap();
    assert_eq!(model.owner_invocations, 1);
    assert_eq!(model.stage, A3ModelStage::Committed);
    assert_eq!(
        model.invoke_owner(capability, A3ModelOutcome::Committed),
        Err(A3ModelError::StaleCapability)
    );
    assert_eq!(model.owner_invocations, 1);
}

#[test]
fn a3_owner_fails_closed_if_witness_disappears_after_capability_mint() {
    let mut model = A3EffectModel::new(operation_id(0xA304), [0xA6; 32]);
    model.mark_attempted().unwrap();
    let capability = model.anchor_attempted(1).unwrap();
    model.witness.available = false;
    assert_eq!(
        model.invoke_owner(capability, A3ModelOutcome::Committed),
        Err(A3ModelError::WitnessUnavailable)
    );
    assert_eq!(model.owner_invocations, 0);
}

#[test]
fn a3_owner_not_committed_receipt_is_terminal_and_not_retried() {
    let mut model = A3EffectModel::new(operation_id(0xA307), [0xA9; 32]);
    model.mark_attempted().unwrap();
    let capability = model.anchor_attempted(1).unwrap();
    model
        .append_unrelated_record();
    model
        .invoke_owner(capability, A3ModelOutcome::NotCommitted)
        .unwrap();
    assert_eq!(model.stage, A3ModelStage::NotCommitted);
    assert_eq!(model.owner_invocations, 1);
    assert_eq!(model.retry_unknown(), Ok(()));
}

#[test]
fn a3_crash_after_attempt_anchor_but_before_owner_recovers_unknown() {
    let mut model = A3EffectModel::new(operation_id(0xA305), [0xA7; 32]);
    model.mark_attempted().unwrap();
    let _capability = model.anchor_attempted(1).unwrap();
    model.crash_and_reopen();
    assert_eq!(model.stage, A3ModelStage::Unknown);
    assert_eq!(model.retry_unknown(), Err(A3ModelError::UnknownCannotRetry));
    assert_eq!(model.owner_invocations, 0);
}

#[test]
fn a3_crash_after_owner_call_without_receipt_recovers_unknown() {
    let mut model = A3EffectModel::new(operation_id(0xA306), [0xA8; 32]);
    model.mark_attempted().unwrap();
    let capability = model.anchor_attempted(1).unwrap();
    model
        .invoke_owner(capability, A3ModelOutcome::Unknown)
        .unwrap();
    model.crash_and_reopen();
    assert_eq!(model.stage, A3ModelStage::Unknown);
    assert_eq!(model.retry_unknown(), Err(A3ModelError::UnknownCannotRetry));
    assert_eq!(model.owner_invocations, 1);
}
