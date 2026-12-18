//! Deterministic, provider-neutral workspace placement reference model.
//!
//! This crate deliberately contains no provider client, credentials, hypervisor
//! mutation, or authority issuance. It evaluates immutable observations and
//! returns an explainable plan. The reservation ledger is an in-memory
//! transition model, not a distributed transaction or provider integration.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

pub mod batch;
pub use batch::{
    canonical_batch_plan_input_bytes, plan_batch, BatchAssignment, BatchMetrics, BatchObjective,
    BatchPlanAlternative, BatchPlacementDecision, BatchPlannerError, BatchUnassignedReason,
    BatchUnassignedWorkspace, MAX_BATCH_PARETO_ALTERNATIVES, MAX_BATCH_RESOURCES,
    MAX_BATCH_SEARCH_NODES, MAX_BATCH_WORKSPACES,
};

/// Pairwise Pareto evaluation is intentionally bounded in v0.1.
pub const MAX_PARETO_CANDIDATES: usize = 2_048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeHealth {
    Ready,
    Degraded,
    Unavailable,
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceVector {
    pub cpu_millicores: u64,
    pub memory_bytes: u64,
    pub gpu_units: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceObservation {
    pub provider_id: String,
    pub resource_id: String,
    pub tenant_allowlist: Vec<String>,
    pub region: String,
    pub security_domain: String,
    pub capabilities: Vec<String>,
    pub health: NodeHealth,
    /// Collector-assigned UTC timestamp in the same clock domain as plan(now_ms).
    pub observed_at_ms: u64,
    pub max_age_ms: u64,
    pub source: String,
    /// Opaque commitment supplied by the adapter. This model does not verify it.
    pub observation_commitment: String,
    pub estimated_latency_ms: Option<u32>,
    pub capacity: ResourceVector,
    pub reserved: ResourceVector,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Objective {
    LatencyFirst,
    PackFirst,
    ParetoFrontier,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementPreferences {
    pub objective: Objective,
    pub preferred_regions: Vec<String>,
    pub preferred_providers: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceIntent {
    pub intent_id: String,
    /// Opaque commitment to the canonical intent bytes; verification is external.
    pub intent_commitment: String,
    pub tenant_id: String,
    /// Empty means any region is permitted. This is a hard constraint.
    pub allowed_regions: Vec<String>,
    pub required_security_domain: Option<String>,
    pub required_capabilities: Vec<String>,
    pub minimum_resources: ResourceVector,
    pub max_observation_age_ms: u64,
    /// When present, unknown latency is ineligible rather than assumed to be zero.
    pub max_estimated_latency_ms: Option<u32>,
    pub preferences: PlacementPreferences,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EligibilityReason {
    MissingProviderIdentity,
    MissingResourceIdentity,
    MissingSource,
    MissingObservationCommitment,
    MissingRegion,
    MissingSecurityDomain,
    FutureObservation,
    StaleObservation,
    InvalidObservationAgePolicy,
    InvalidCapacity,
    ReservedExceedsCapacity,
    NotReady,
    TenantNotAllowed,
    RegionNotAllowed,
    SecurityDomainMismatch,
    MissingCapability,
    InsufficientCpu,
    InsufficientMemory,
    InsufficientGpu,
    LatencyUnknown,
    LatencyBudgetExceeded,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RejectedCandidate {
    pub provider_id: String,
    pub resource_id: String,
    pub reasons: Vec<EligibilityReason>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementCandidate {
    pub provider_id: String,
    pub resource_id: String,
    pub region: String,
    pub estimated_latency_ms: Option<u32>,
    pub remaining_after_placement: ResourceVector,
    /// Sum of post-placement free-capacity ratios, one million = 100%.
    /// Sum of normalized CPU/memory/GPU headroom, used only for pack-first ordering.
    pub normalized_headroom_ppm: u64,
    pub preferred_region_rank: u32,
    pub preferred_provider_rank: u32,
    pub observation_commitment: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ResourceIdentity {
    pub provider_id: String,
    pub resource_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservationEvidenceRef {
    pub provider_id: String,
    pub resource_id: String,
    pub commitment: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanDecision {
    pub policy_version: String,
    pub intent_id: String,
    pub intent_commitment: String,
    pub generated_at_ms: u64,
    pub selected: Option<PlacementCandidate>,
    /// All eligible candidates in deterministic order.
    pub ranked_candidates: Vec<PlacementCandidate>,
    /// Non-dominated candidates under the published Pareto dimensions.
    pub pareto_frontier: Vec<ResourceIdentity>,
    pub rejected_candidates: Vec<RejectedCandidate>,
    /// Commitments remain bound to the provider/resource identity they describe.
    pub observation_evidence: Vec<ObservationEvidenceRef>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlannerError {
    InvalidIntent(&'static str),
    DuplicateObservation {
        provider_id: String,
        resource_id: String,
    },
    ParetoCandidateLimitExceeded {
        eligible: usize,
        limit: usize,
    },
    InvalidPolicyVersion,
}

/// Canonical, versioned intent bytes for an external digest/signature layer.
///
/// The self-referential `intent_commitment` field is deliberately excluded.
/// Set-valued fields are sorted and deduplicated; preference lists preserve order.
/// Strings are encoded as their exact UTF-8 bytes with a u64 big-endian length.
/// No Unicode normalization or cryptographic hashing is performed here.
pub fn canonical_workspace_intent_bytes(intent: &WorkspaceIntent) -> Vec<u8> {
    let mut out = b"xenia.workspace.intent\0v1".to_vec();
    write_string(&mut out, &intent.intent_id);
    write_string(&mut out, &intent.tenant_id);
    write_string_set(&mut out, &intent.allowed_regions);
    write_optional_string(&mut out, intent.required_security_domain.as_deref());
    write_string_set(&mut out, &intent.required_capabilities);
    write_resource_vector(&mut out, intent.minimum_resources);
    write_u64(&mut out, intent.max_observation_age_ms);
    write_optional_u32(&mut out, intent.max_estimated_latency_ms);
    out.push(objective_tag(intent.preferences.objective));
    write_string_list(&mut out, &intent.preferences.preferred_regions);
    write_string_list(&mut out, &intent.preferences.preferred_providers);
    out
}

/// Canonical, versioned observation bytes for an external digest/signature layer.
///
/// The self-referential `observation_commitment` field is deliberately excluded.
/// Tenant allowlists and capabilities are set-valued and normalized; all other
/// fields are encoded in a fixed order. This function does not verify source
/// identity, timestamp freshness, signatures, or the truth of provider claims.
pub fn canonical_resource_observation_bytes(observation: &ResourceObservation) -> Vec<u8> {
    let mut out = b"xenia.workspace.resource-observation\0v1".to_vec();
    write_string(&mut out, &observation.provider_id);
    write_string(&mut out, &observation.resource_id);
    write_string_set(&mut out, &observation.tenant_allowlist);
    write_string(&mut out, &observation.region);
    write_string(&mut out, &observation.security_domain);
    write_string_set(&mut out, &observation.capabilities);
    out.push(health_tag(observation.health));
    write_u64(&mut out, observation.observed_at_ms);
    write_u64(&mut out, observation.max_age_ms);
    write_string(&mut out, &observation.source);
    write_optional_u32(&mut out, observation.estimated_latency_ms);
    write_resource_vector(&mut out, observation.capacity);
    write_resource_vector(&mut out, observation.reserved);
    out
}

fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn write_string(out: &mut Vec<u8>, value: &str) {
    write_u64(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn write_string_list(out: &mut Vec<u8>, values: &[String]) {
    write_u64(out, values.len() as u64);
    for value in values {
        write_string(out, value);
    }
}

fn write_string_set(out: &mut Vec<u8>, values: &[String]) {
    let mut normalized = values.to_vec();
    normalized.sort();
    normalized.dedup();
    write_string_list(out, &normalized);
}

fn write_optional_string(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            out.push(1);
            write_string(out, value);
        }
        None => out.push(0),
    }
}

fn write_optional_u32(out: &mut Vec<u8>, value: Option<u32>) {
    match value {
        Some(value) => {
            out.push(1);
            write_u32(out, value);
        }
        None => out.push(0),
    }
}

fn write_resource_vector(out: &mut Vec<u8>, value: ResourceVector) {
    write_u64(out, value.cpu_millicores);
    write_u64(out, value.memory_bytes);
    write_u64(out, value.gpu_units);
}

fn objective_tag(value: Objective) -> u8 {
    match value {
        Objective::LatencyFirst => 0,
        Objective::PackFirst => 1,
        Objective::ParetoFrontier => 2,
    }
}

fn health_tag(value: NodeHealth) -> u8 {
    match value {
        NodeHealth::Ready => 0,
        NodeHealth::Degraded => 1,
        NodeHealth::Unavailable => 2,
        NodeHealth::Unknown => 3,
    }
}

/// Canonical, replayable bytes for a complete placement decision input.
///
/// Binds the policy version, planner time, canonical intent bytes, and every
/// observation in provider/resource order. Duplicate provider/resource pairs
/// are rejected rather than silently choosing an order-dependent winner.
/// Hash/signature creation and verification are intentionally external.
pub fn canonical_plan_input_bytes(
    intent: &WorkspaceIntent,
    observations: &[ResourceObservation],
    policy_version: &str,
    now_ms: u64,
) -> Result<Vec<u8>, PlannerError> {
    validate_intent(intent)?;
    if policy_version.trim().is_empty() {
        return Err(PlannerError::InvalidPolicyVersion);
    }

    let mut ordered = observations.to_vec();
    ordered.sort_by(|a, b| (&a.provider_id, &a.resource_id).cmp(&(&b.provider_id, &b.resource_id)));

    let mut identities = BTreeSet::new();
    for observation in &ordered {
        let identity = (
            observation.provider_id.clone(),
            observation.resource_id.clone(),
        );
        if !identities.insert(identity.clone()) {
            return Err(PlannerError::DuplicateObservation {
                provider_id: identity.0,
                resource_id: identity.1,
            });
        }
    }

    let mut out = b"xenia.workspace.plan-input\0v1".to_vec();
    write_string(&mut out, policy_version);
    write_u64(&mut out, now_ms);

    let intent_bytes = canonical_workspace_intent_bytes(intent);
    write_u64(&mut out, intent_bytes.len() as u64);
    out.extend_from_slice(&intent_bytes);

    write_u64(&mut out, ordered.len() as u64);
    for observation in &ordered {
        let observation_bytes = canonical_resource_observation_bytes(observation);
        write_u64(&mut out, observation_bytes.len() as u64);
        out.extend_from_slice(&observation_bytes);
    }

    Ok(out)
}

pub fn plan(
    intent: &WorkspaceIntent,
    observations: &[ResourceObservation],
    policy_version: &str,
    now_ms: u64,
) -> Result<PlanDecision, PlannerError> {
    validate_intent(intent)?;
    if intent.intent_commitment.trim().is_empty() {
        return Err(PlannerError::InvalidIntent("intent_commitment is required"));
    }
    if policy_version.trim().is_empty() {
        return Err(PlannerError::InvalidPolicyVersion);
    }

    let mut identities = BTreeSet::new();
    for observation in observations {
        let identity = (
            observation.provider_id.clone(),
            observation.resource_id.clone(),
        );
        if !identities.insert(identity.clone()) {
            return Err(PlannerError::DuplicateObservation {
                provider_id: identity.0,
                resource_id: identity.1,
            });
        }
    }

    let mut ordered_observations = observations.to_vec();
    ordered_observations
        .sort_by(|a, b| (&a.provider_id, &a.resource_id).cmp(&(&b.provider_id, &b.resource_id)));

    let mut eligible = Vec::new();
    let mut rejected = Vec::new();
    let mut observation_evidence = Vec::new();

    for observation in &ordered_observations {
        if !observation.observation_commitment.is_empty() {
            observation_evidence.push(ObservationEvidenceRef {
                provider_id: observation.provider_id.clone(),
                resource_id: observation.resource_id.clone(),
                commitment: observation.observation_commitment.clone(),
            });
        }

        let reasons = eligibility_reasons(intent, observation, now_ms);
        if reasons.is_empty() {
            eligible.push(make_candidate(intent, observation));
        } else {
            rejected.push(RejectedCandidate {
                provider_id: observation.provider_id.clone(),
                resource_id: observation.resource_id.clone(),
                reasons,
            });
        }
    }

    eligible.sort_by(|a, b| compare_candidates(a, b, intent.preferences.objective));

    let mut frontier = if intent.preferences.objective == Objective::ParetoFrontier {
        if eligible.len() > MAX_PARETO_CANDIDATES {
            return Err(PlannerError::ParetoCandidateLimitExceeded {
                eligible: eligible.len(),
                limit: MAX_PARETO_CANDIDATES,
            });
        }
        eligible
            .iter()
            .filter(|candidate| {
                !eligible.iter().any(|other| {
                    (other.provider_id != candidate.provider_id
                        || other.resource_id != candidate.resource_id)
                        && dominates(other, candidate)
                })
            })
            .map(|candidate| ResourceIdentity {
                provider_id: candidate.provider_id.clone(),
                resource_id: candidate.resource_id.clone(),
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    frontier.sort();

    let selected = eligible.first().cloned();

    Ok(PlanDecision {
        policy_version: policy_version.to_owned(),
        intent_id: intent.intent_id.clone(),
        intent_commitment: intent.intent_commitment.clone(),
        generated_at_ms: now_ms,
        selected,
        ranked_candidates: eligible,
        pareto_frontier: frontier,
        rejected_candidates: rejected,
        observation_evidence,
    })
}

fn validate_intent(intent: &WorkspaceIntent) -> Result<(), PlannerError> {
    if intent.intent_id.trim().is_empty() {
        return Err(PlannerError::InvalidIntent("intent_id is required"));
    }
    if intent.tenant_id.trim().is_empty() {
        return Err(PlannerError::InvalidIntent("tenant_id is required"));
    }
    if intent.max_observation_age_ms == 0 {
        return Err(PlannerError::InvalidIntent(
            "max_observation_age_ms must be positive",
        ));
    }
    if intent.minimum_resources.cpu_millicores == 0 {
        return Err(PlannerError::InvalidIntent("minimum CPU must be positive"));
    }
    if intent.minimum_resources.memory_bytes == 0 {
        return Err(PlannerError::InvalidIntent(
            "minimum memory must be positive",
        ));
    }
    Ok(())
}

fn eligibility_reasons(
    intent: &WorkspaceIntent,
    observation: &ResourceObservation,
    now_ms: u64,
) -> Vec<EligibilityReason> {
    let mut reasons = Vec::new();

    if observation.provider_id.trim().is_empty() {
        reasons.push(EligibilityReason::MissingProviderIdentity);
    }
    if observation.resource_id.trim().is_empty() {
        reasons.push(EligibilityReason::MissingResourceIdentity);
    }
    if observation.source.trim().is_empty() {
        reasons.push(EligibilityReason::MissingSource);
    }
    if observation.observation_commitment.trim().is_empty() {
        reasons.push(EligibilityReason::MissingObservationCommitment);
    }
    if observation.region.trim().is_empty() {
        reasons.push(EligibilityReason::MissingRegion);
    }
    if observation.security_domain.trim().is_empty() {
        reasons.push(EligibilityReason::MissingSecurityDomain);
    }
    if observation.max_age_ms == 0 {
        reasons.push(EligibilityReason::InvalidObservationAgePolicy);
    }
    if observation.observed_at_ms > now_ms {
        reasons.push(EligibilityReason::FutureObservation);
    } else {
        let age = now_ms - observation.observed_at_ms;
        if observation.max_age_ms == 0
            || age > observation.max_age_ms.min(intent.max_observation_age_ms)
        {
            reasons.push(EligibilityReason::StaleObservation);
        }
    }

    if observation.capacity.cpu_millicores == 0 || observation.capacity.memory_bytes == 0 {
        reasons.push(EligibilityReason::InvalidCapacity);
    }
    if observation.reserved.cpu_millicores > observation.capacity.cpu_millicores
        || observation.reserved.memory_bytes > observation.capacity.memory_bytes
        || observation.reserved.gpu_units > observation.capacity.gpu_units
    {
        reasons.push(EligibilityReason::ReservedExceedsCapacity);
    }

    if observation.health != NodeHealth::Ready {
        reasons.push(EligibilityReason::NotReady);
    }
    if !observation
        .tenant_allowlist
        .iter()
        .any(|tenant| tenant == &intent.tenant_id)
    {
        reasons.push(EligibilityReason::TenantNotAllowed);
    }
    if !intent.allowed_regions.is_empty()
        && !intent
            .allowed_regions
            .iter()
            .any(|region| region == &observation.region)
    {
        reasons.push(EligibilityReason::RegionNotAllowed);
    }
    if let Some(required) = &intent.required_security_domain {
        if required != &observation.security_domain {
            reasons.push(EligibilityReason::SecurityDomainMismatch);
        }
    }
    for capability in &intent.required_capabilities {
        if !observation
            .capabilities
            .iter()
            .any(|available| available == capability)
        {
            reasons.push(EligibilityReason::MissingCapability);
        }
    }

    let free_cpu = observation
        .capacity
        .cpu_millicores
        .saturating_sub(observation.reserved.cpu_millicores);
    let free_memory = observation
        .capacity
        .memory_bytes
        .saturating_sub(observation.reserved.memory_bytes);
    let free_gpu = observation
        .capacity
        .gpu_units
        .saturating_sub(observation.reserved.gpu_units);

    if free_cpu < intent.minimum_resources.cpu_millicores {
        reasons.push(EligibilityReason::InsufficientCpu);
    }
    if free_memory < intent.minimum_resources.memory_bytes {
        reasons.push(EligibilityReason::InsufficientMemory);
    }
    if free_gpu < intent.minimum_resources.gpu_units {
        reasons.push(EligibilityReason::InsufficientGpu);
    }

    if let Some(max_latency) = intent.max_estimated_latency_ms {
        match observation.estimated_latency_ms {
            None => reasons.push(EligibilityReason::LatencyUnknown),
            Some(latency) if latency > max_latency => {
                reasons.push(EligibilityReason::LatencyBudgetExceeded)
            }
            Some(_) => {}
        }
    }

    reasons
}

fn make_candidate(
    intent: &WorkspaceIntent,
    observation: &ResourceObservation,
) -> PlacementCandidate {
    let remaining = ResourceVector {
        cpu_millicores: observation.capacity.cpu_millicores
            - observation.reserved.cpu_millicores
            - intent.minimum_resources.cpu_millicores,
        memory_bytes: observation.capacity.memory_bytes
            - observation.reserved.memory_bytes
            - intent.minimum_resources.memory_bytes,
        gpu_units: observation.capacity.gpu_units
            - observation.reserved.gpu_units
            - intent.minimum_resources.gpu_units,
    };

    let normalized_headroom_ppm =
        ratio_ppm(
            remaining.cpu_millicores,
            observation.capacity.cpu_millicores,
        ) + ratio_ppm(remaining.memory_bytes, observation.capacity.memory_bytes)
            + ratio_ppm(remaining.gpu_units, observation.capacity.gpu_units);

    PlacementCandidate {
        provider_id: observation.provider_id.clone(),
        resource_id: observation.resource_id.clone(),
        region: observation.region.clone(),
        estimated_latency_ms: observation.estimated_latency_ms,
        remaining_after_placement: remaining,
        normalized_headroom_ppm,
        preferred_region_rank: preference_rank(
            &observation.region,
            &intent.preferences.preferred_regions,
        ),
        preferred_provider_rank: preference_rank(
            &observation.provider_id,
            &intent.preferences.preferred_providers,
        ),
        observation_commitment: observation.observation_commitment.clone(),
    }
}

fn ratio_ppm(remaining: u64, capacity: u64) -> u64 {
    if capacity == 0 {
        0
    } else {
        ((remaining as u128 * 1_000_000) / capacity as u128) as u64
    }
}

fn preference_rank(value: &str, preferences: &[String]) -> u32 {
    if preferences.is_empty() {
        0
    } else {
        preferences
            .iter()
            .position(|candidate| candidate == value)
            .unwrap_or(preferences.len()) as u32
    }
}

fn latency_key(candidate: &PlacementCandidate) -> u32 {
    candidate.estimated_latency_ms.unwrap_or(u32::MAX)
}

fn compare_candidates(
    a: &PlacementCandidate,
    b: &PlacementCandidate,
    objective: Objective,
) -> Ordering {
    let preference_order = a
        .preferred_region_rank
        .cmp(&b.preferred_region_rank)
        .then_with(|| a.preferred_provider_rank.cmp(&b.preferred_provider_rank));

    let objective_order = match objective {
        Objective::LatencyFirst => latency_key(a)
            .cmp(&latency_key(b))
            .then_with(|| a.normalized_headroom_ppm.cmp(&b.normalized_headroom_ppm)),
        Objective::PackFirst => a
            .normalized_headroom_ppm
            .cmp(&b.normalized_headroom_ppm)
            .then_with(|| latency_key(a).cmp(&latency_key(b))),
        Objective::ParetoFrontier => latency_key(a)
            .cmp(&latency_key(b))
            .then_with(|| a.normalized_headroom_ppm.cmp(&b.normalized_headroom_ppm)),
    };

    preference_order
        .then(objective_order)
        .then_with(|| a.provider_id.cmp(&b.provider_id))
        .then_with(|| a.resource_id.cmp(&b.resource_id))
}

fn dominates(a: &PlacementCandidate, b: &PlacementCandidate) -> bool {
    // Preference ranks and latency are minimized. Absolute remaining CPU,
    // memory and GPU are maximized independently; this preserves tradeoffs
    // across unlike resources instead of collapsing them into one scalar.
    let no_worse = a.preferred_region_rank <= b.preferred_region_rank
        && a.preferred_provider_rank <= b.preferred_provider_rank
        && latency_key(a) <= latency_key(b)
        && a.remaining_after_placement.cpu_millicores >= b.remaining_after_placement.cpu_millicores
        && a.remaining_after_placement.memory_bytes >= b.remaining_after_placement.memory_bytes
        && a.remaining_after_placement.gpu_units >= b.remaining_after_placement.gpu_units;
    let strictly_better = a.preferred_region_rank < b.preferred_region_rank
        || a.preferred_provider_rank < b.preferred_provider_rank
        || latency_key(a) < latency_key(b)
        || a.remaining_after_placement.cpu_millicores > b.remaining_after_placement.cpu_millicores
        || a.remaining_after_placement.memory_bytes > b.remaining_after_placement.memory_bytes
        || a.remaining_after_placement.gpu_units > b.remaining_after_placement.gpu_units;

    no_worse && strictly_better
}

// ---- Reservation lifecycle reference model ---------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservationState {
    Held,
    Dispatching,
    Unknown,
    Committed,
    Released,
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderOutcome {
    Committed,
    NotCommitted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservationRecord {
    pub request_id: String,
    pub resource: ResourceIdentity,
    pub units: u64,
    pub lease_expires_at_ms: u64,
    pub state: ReservationState,
    /// Evidence commitment for the provider's terminal outcome, not verified here.
    pub provider_outcome: Option<ProviderOutcome>,
    pub outcome_commitment: Option<String>,
    /// Evidence commitment for release/deallocation after a committed outcome.
    pub release_observation_commitment: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReserveResult {
    Created,
    Existing(ReservationState),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReservationError {
    InvalidResource,
    InvalidUnits,
    InvalidLease,
    LeaseExpired,
    UnknownResource,
    UnknownRequest,
    CapacityAlreadyDefined,
    CapacityExceeded,
    IdempotencyConflict,
    InvalidTransition,
    UnknownRequiresReconciliation,
    MissingOutcomeCommitment,
    MissingReleaseCommitment,
}

#[derive(Clone, Debug, Default)]
pub struct ReservationLedger {
    capacities: BTreeMap<ResourceIdentity, u64>,
    records: BTreeMap<String, ReservationRecord>,
}

impl ReservationLedger {
    pub fn define_capacity(
        &mut self,
        provider_id: &str,
        resource_id: &str,
        capacity: u64,
    ) -> Result<(), ReservationError> {
        if provider_id.trim().is_empty() || resource_id.trim().is_empty() || capacity == 0 {
            return Err(ReservationError::InvalidResource);
        }
        let identity = ResourceIdentity {
            provider_id: provider_id.to_owned(),
            resource_id: resource_id.to_owned(),
        };
        if self.capacities.contains_key(&identity) {
            return Err(ReservationError::CapacityAlreadyDefined);
        }
        self.capacities.insert(identity, capacity);
        Ok(())
    }

    pub fn reserve(
        &mut self,
        request_id: &str,
        provider_id: &str,
        resource_id: &str,
        units: u64,
        now_ms: u64,
        lease_expires_at_ms: u64,
    ) -> Result<ReserveResult, ReservationError> {
        if request_id.trim().is_empty()
            || provider_id.trim().is_empty()
            || resource_id.trim().is_empty()
        {
            return Err(ReservationError::InvalidResource);
        }
        if units == 0 {
            return Err(ReservationError::InvalidUnits);
        }

        let identity = ResourceIdentity {
            provider_id: provider_id.to_owned(),
            resource_id: resource_id.to_owned(),
        };

        if let Some(existing) = self.records.get(request_id) {
            if existing.resource == identity && existing.units == units {
                return Ok(ReserveResult::Existing(existing.state));
            }
            return Err(ReservationError::IdempotencyConflict);
        }

        if lease_expires_at_ms <= now_ms {
            return Err(ReservationError::InvalidLease);
        }
        let capacity = *self
            .capacities
            .get(&identity)
            .ok_or(ReservationError::UnknownResource)?;
        let used = self.used_units(provider_id, resource_id);
        if used.saturating_add(units) > capacity {
            return Err(ReservationError::CapacityExceeded);
        }

        self.records.insert(
            request_id.to_owned(),
            ReservationRecord {
                request_id: request_id.to_owned(),
                resource: identity,
                units,
                lease_expires_at_ms,
                state: ReservationState::Held,
                provider_outcome: None,
                outcome_commitment: None,
                release_observation_commitment: None,
            },
        );
        Ok(ReserveResult::Created)
    }

    /// Returns true only when this call newly crossed the dispatch barrier.
    /// Expired holds become terminal before returning; they cannot be dispatched.
    pub fn begin_provider_dispatch(
        &mut self,
        request_id: &str,
        now_ms: u64,
    ) -> Result<bool, ReservationError> {
        let record = self
            .records
            .get_mut(request_id)
            .ok_or(ReservationError::UnknownRequest)?;
        match record.state {
            ReservationState::Held if record.lease_expires_at_ms <= now_ms => {
                record.state = ReservationState::Expired;
                Err(ReservationError::LeaseExpired)
            }
            ReservationState::Held => {
                record.state = ReservationState::Dispatching;
                Ok(true)
            }
            ReservationState::Dispatching => Ok(false),
            ReservationState::Unknown => Err(ReservationError::UnknownRequiresReconciliation),
            ReservationState::Committed
            | ReservationState::Released
            | ReservationState::Expired => Err(ReservationError::InvalidTransition),
        }
    }

    pub fn mark_unknown(&mut self, request_id: &str) -> Result<(), ReservationError> {
        let record = self
            .records
            .get_mut(request_id)
            .ok_or(ReservationError::UnknownRequest)?;
        match record.state {
            ReservationState::Dispatching => {
                record.state = ReservationState::Unknown;
                Ok(())
            }
            ReservationState::Unknown => Ok(()),
            _ => Err(ReservationError::InvalidTransition),
        }
    }

    /// Reconciles a dispatched provider operation only with a non-empty
    /// terminal-outcome commitment. The commitment is retained for replay checks;
    /// this reference model does not verify its cryptographic provenance.
    pub fn reconcile(
        &mut self,
        request_id: &str,
        outcome: ProviderOutcome,
        outcome_commitment: &str,
    ) -> Result<ReservationState, ReservationError> {
        if outcome_commitment.trim().is_empty() {
            return Err(ReservationError::MissingOutcomeCommitment);
        }
        let record = self
            .records
            .get_mut(request_id)
            .ok_or(ReservationError::UnknownRequest)?;

        let target = match outcome {
            ProviderOutcome::Committed => ReservationState::Committed,
            ProviderOutcome::NotCommitted => ReservationState::Released,
        };

        match record.state {
            ReservationState::Dispatching | ReservationState::Unknown => {
                record.state = target;
                record.provider_outcome = Some(outcome);
                record.outcome_commitment = Some(outcome_commitment.to_owned());
                Ok(target)
            }
            state
                if state == target
                    && record.provider_outcome == Some(outcome)
                    && record.outcome_commitment.as_deref() == Some(outcome_commitment) =>
            {
                Ok(state)
            }
            _ => Err(ReservationError::InvalidTransition),
        }
    }

    /// Only an undispatched Held reservation can expire automatically.
    /// Dispatching and Unknown retain capacity until an evidenced provider outcome.
    pub fn expire_held(&mut self, now_ms: u64) -> Vec<String> {
        let mut expired = Vec::new();
        for record in self.records.values_mut() {
            if record.state == ReservationState::Held && record.lease_expires_at_ms <= now_ms {
                record.state = ReservationState::Expired;
                expired.push(record.request_id.clone());
            }
        }
        expired.sort();
        expired
    }

    /// Frees committed capacity only after a non-empty release-observation
    /// commitment. Replaying the same commitment is idempotent; a conflicting
    /// terminal release record is rejected.
    pub fn release_committed(
        &mut self,
        request_id: &str,
        release_observation_commitment: &str,
    ) -> Result<(), ReservationError> {
        if release_observation_commitment.trim().is_empty() {
            return Err(ReservationError::MissingReleaseCommitment);
        }
        let record = self
            .records
            .get_mut(request_id)
            .ok_or(ReservationError::UnknownRequest)?;
        match record.state {
            ReservationState::Committed => {
                record.state = ReservationState::Released;
                record.release_observation_commitment =
                    Some(release_observation_commitment.to_owned());
                Ok(())
            }
            ReservationState::Released
                if record.provider_outcome == Some(ProviderOutcome::Committed)
                    && record.release_observation_commitment.as_deref()
                        == Some(release_observation_commitment) =>
            {
                Ok(())
            }
            _ => Err(ReservationError::InvalidTransition),
        }
    }

    pub fn record(&self, request_id: &str) -> Option<&ReservationRecord> {
        self.records.get(request_id)
    }

    pub fn used_units(&self, provider_id: &str, resource_id: &str) -> u64 {
        self.records
            .values()
            .filter(|record| {
                record.resource.provider_id == provider_id
                    && record.resource.resource_id == resource_id
                    && matches!(
                        record.state,
                        ReservationState::Held
                            | ReservationState::Dispatching
                            | ReservationState::Unknown
                            | ReservationState::Committed
                    )
            })
            .fold(0u64, |total, record| total.saturating_add(record.units))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::thread;

    const NOW: u64 = 10_000;

    fn intent() -> WorkspaceIntent {
        WorkspaceIntent {
            intent_id: "intent-01".into(),
            intent_commitment: "blake3:intent-01".into(),
            tenant_id: "tenant-a".into(),
            allowed_regions: vec!["eu-west".into()],
            required_security_domain: Some("confidential".into()),
            required_capabilities: vec!["gpu.vulkan".into()],
            minimum_resources: ResourceVector {
                cpu_millicores: 2_000,
                memory_bytes: 4_000,
                gpu_units: 1,
            },
            max_observation_age_ms: 5_000,
            max_estimated_latency_ms: Some(40),
            preferences: PlacementPreferences {
                objective: Objective::LatencyFirst,
                preferred_regions: vec!["eu-west".into()],
                preferred_providers: vec!["provider-a".into()],
            },
        }
    }

    fn observation(resource_id: &str, latency: Option<u32>) -> ResourceObservation {
        ResourceObservation {
            provider_id: "provider-a".into(),
            resource_id: resource_id.into(),
            tenant_allowlist: vec!["tenant-a".into()],
            region: "eu-west".into(),
            security_domain: "confidential".into(),
            capabilities: vec!["gpu.vulkan".into()],
            health: NodeHealth::Ready,
            observed_at_ms: NOW - 100,
            max_age_ms: 2_000,
            source: "libvirt://host-a".into(),
            observation_commitment: format!("blake3:test:{resource_id}"),
            estimated_latency_ms: latency,
            capacity: ResourceVector {
                cpu_millicores: 8_000,
                memory_bytes: 16_000,
                gpu_units: 2,
            },
            reserved: ResourceVector::default(),
        }
    }

    fn rejection_for(decision: &PlanDecision, resource_id: &str) -> Vec<EligibilityReason> {
        decision
            .rejected_candidates
            .iter()
            .find(|candidate| candidate.resource_id == resource_id)
            .expect("expected a rejection")
            .reasons
            .clone()
    }

    #[test]
    fn selects_a_feasible_candidate_and_preserves_observation_commitment() {
        let observations = vec![observation("host-01", Some(12))];
        let decision = plan(&intent(), &observations, "placement-v0.1", NOW).unwrap();
        assert_eq!(decision.selected.as_ref().unwrap().resource_id, "host-01");
        assert_eq!(decision.intent_commitment, "blake3:intent-01".to_string());
        assert_eq!(
            decision.observation_evidence,
            vec![ObservationEvidenceRef {
                provider_id: "provider-a".into(),
                resource_id: "host-01".into(),
                commitment: "blake3:test:host-01".into(),
            }]
        );
    }

    #[test]
    fn rejects_cross_tenant_resource() {
        let mut candidate = observation("host-01", Some(12));
        candidate.tenant_allowlist = vec!["tenant-b".into()];
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        assert!(rejection_for(&decision, "host-01").contains(&EligibilityReason::TenantNotAllowed));
        assert!(decision.selected.is_none());
    }

    #[test]
    fn rejects_stale_observation_at_the_stricter_age_bound() {
        let mut candidate = observation("host-01", Some(12));
        candidate.observed_at_ms = NOW - 2_001;
        candidate.max_age_ms = 10_000;
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        assert!(rejection_for(&decision, "host-01").contains(&EligibilityReason::StaleObservation));
    }

    #[test]
    fn rejects_future_observation_instead_of_treating_it_as_fresh() {
        let mut candidate = observation("host-01", Some(12));
        candidate.observed_at_ms = NOW + 1;
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        assert!(
            rejection_for(&decision, "host-01").contains(&EligibilityReason::FutureObservation)
        );
    }

    #[test]
    fn rejects_region_and_security_domain_violations() {
        let mut candidate = observation("host-01", Some(12));
        candidate.region = "us-east".into();
        candidate.security_domain = "general".into();
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        let reasons = rejection_for(&decision, "host-01");
        assert!(reasons.contains(&EligibilityReason::RegionNotAllowed));
        assert!(reasons.contains(&EligibilityReason::SecurityDomainMismatch));
    }

    #[test]
    fn rejects_missing_hardware_capability() {
        let mut candidate = observation("host-01", Some(12));
        candidate.capabilities.clear();
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        assert!(
            rejection_for(&decision, "host-01").contains(&EligibilityReason::MissingCapability)
        );
    }

    #[test]
    fn rejects_insufficient_capacity_in_each_dimension() {
        let mut candidate = observation("host-01", Some(12));
        candidate.capacity = ResourceVector {
            cpu_millicores: 1_000,
            memory_bytes: 2_000,
            gpu_units: 0,
        };
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        let reasons = rejection_for(&decision, "host-01");
        assert!(reasons.contains(&EligibilityReason::InsufficientCpu));
        assert!(reasons.contains(&EligibilityReason::InsufficientMemory));
        assert!(reasons.contains(&EligibilityReason::InsufficientGpu));
    }

    #[test]
    fn unknown_latency_fails_a_hard_latency_budget() {
        let candidate = observation("host-01", None);
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        assert!(rejection_for(&decision, "host-01").contains(&EligibilityReason::LatencyUnknown));
    }

    #[test]
    fn latency_budget_is_a_hard_gate_not_a_soft_score() {
        let candidate = observation("host-01", Some(41));
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        assert!(
            rejection_for(&decision, "host-01").contains(&EligibilityReason::LatencyBudgetExceeded)
        );
    }

    #[test]
    fn rejects_unknown_health_and_missing_provenance() {
        let mut candidate = observation("host-01", Some(12));
        candidate.health = NodeHealth::Unknown;
        candidate.source.clear();
        candidate.observation_commitment.clear();
        let decision = plan(&intent(), &[candidate], "v1", NOW).unwrap();
        let reasons = rejection_for(&decision, "host-01");
        assert!(reasons.contains(&EligibilityReason::NotReady));
        assert!(reasons.contains(&EligibilityReason::MissingSource));
        assert!(reasons.contains(&EligibilityReason::MissingObservationCommitment));
    }

    #[test]
    fn duplicate_provider_resource_observations_abort_the_plan() {
        let candidate = observation("host-01", Some(12));
        let error = plan(&intent(), &[candidate.clone(), candidate], "v1", NOW).unwrap_err();
        assert!(matches!(error, PlannerError::DuplicateObservation { .. }));
    }

    #[test]
    fn output_is_independent_of_input_observation_order() {
        let candidates = vec![
            observation("host-03", Some(20)),
            observation("host-01", Some(10)),
            observation("host-02", Some(15)),
        ];
        let forward = plan(&intent(), &candidates, "v1", NOW).unwrap();
        let reverse = plan(
            &intent(),
            &candidates.iter().cloned().rev().collect::<Vec<_>>(),
            "v1",
            NOW,
        )
        .unwrap();
        assert_eq!(forward, reverse);
    }

    #[test]
    fn latency_first_and_pack_first_make_different_explicit_choices() {
        let mut large_fast = observation("large-fast", Some(5));
        large_fast.capacity = ResourceVector {
            cpu_millicores: 16_000,
            memory_bytes: 32_000,
            gpu_units: 4,
        };
        let mut small_slow = observation("small-slow", Some(20));
        small_slow.capacity = ResourceVector {
            cpu_millicores: 4_000,
            memory_bytes: 8_000,
            gpu_units: 1,
        };
        let observations = vec![large_fast, small_slow];

        let mut request = intent();
        request.preferences.objective = Objective::LatencyFirst;
        let latency = plan(&request, &observations, "v1", NOW).unwrap();
        assert_eq!(latency.selected.unwrap().resource_id, "large-fast");

        request.preferences.objective = Objective::PackFirst;
        let packed = plan(&request, &observations, "v1", NOW).unwrap();
        assert_eq!(packed.selected.unwrap().resource_id, "small-slow");
    }

    #[test]
    fn non_pareto_planning_handles_ten_thousand_resources() {
        let observations = (0..10_000)
            .map(|index| observation(&format!("host-{index:05}"), Some((index % 50) as u32)))
            .collect::<Vec<_>>();
        let decision = plan(&intent(), &observations, "v1", NOW).unwrap();
        assert_eq!(decision.ranked_candidates.len(), 10_000);
        assert_eq!(
            decision.selected.as_ref().unwrap().resource_id,
            "host-00000"
        );
        assert!(decision.pareto_frontier.is_empty());
    }

    #[test]
    fn pareto_planning_fails_closed_above_the_candidate_bound() {
        let observations = (0..=MAX_PARETO_CANDIDATES)
            .map(|index| observation(&format!("host-{index:05}"), Some((index % 50) as u32)))
            .collect::<Vec<_>>();
        let mut request = intent();
        request.preferences.objective = Objective::ParetoFrontier;
        assert_eq!(
            plan(&request, &observations, "v1", NOW).unwrap_err(),
            PlannerError::ParetoCandidateLimitExceeded {
                eligible: MAX_PARETO_CANDIDATES + 1,
                limit: MAX_PARETO_CANDIDATES,
            }
        );
    }

    #[test]
    fn pareto_frontier_keeps_latency_capacity_tradeoffs() {
        let mut fastest = observation("fast-small", Some(5));
        fastest.capacity = ResourceVector {
            cpu_millicores: 4_000,
            memory_bytes: 8_000,
            gpu_units: 1,
        };
        let mut slower = observation("slow-large", Some(20));
        slower.capacity = ResourceVector {
            cpu_millicores: 16_000,
            memory_bytes: 32_000,
            gpu_units: 4,
        };
        let mut dominated = observation("dominated", Some(25));
        dominated.capacity = ResourceVector {
            cpu_millicores: 16_000,
            memory_bytes: 32_000,
            gpu_units: 4,
        };
        let mut request = intent();
        request.preferences.objective = Objective::ParetoFrontier;
        let decision = plan(&request, &[fastest, slower, dominated], "v1", NOW).unwrap();
        assert!(decision.pareto_frontier.contains(&ResourceIdentity {
            provider_id: "provider-a".into(),
            resource_id: "fast-small".into(),
        }));
        assert!(decision.pareto_frontier.contains(&ResourceIdentity {
            provider_id: "provider-a".into(),
            resource_id: "slow-large".into(),
        }));
        assert!(!decision.pareto_frontier.contains(&ResourceIdentity {
            provider_id: "provider-a".into(),
            resource_id: "dominated".into(),
        }));
    }

    #[test]
    fn plan_reports_policy_and_generation_time() {
        let decision = plan(&intent(), &[], "policy-sha256:abc", NOW).unwrap();
        assert_eq!(decision.policy_version, "policy-sha256:abc");
        assert_eq!(decision.generated_at_ms, NOW);
        assert!(decision.selected.is_none());
    }

    #[test]
    fn rejects_missing_intent_commitment() {
        let mut invalid = intent();
        invalid.intent_commitment.clear();
        assert_eq!(
            plan(&invalid, &[], "v1", NOW).unwrap_err(),
            PlannerError::InvalidIntent("intent_commitment is required")
        );
    }

    #[test]
    fn rejects_missing_policy_version() {
        assert_eq!(
            plan(&intent(), &[], "", NOW).unwrap_err(),
            PlannerError::InvalidPolicyVersion
        );
    }

    #[test]
    fn rejects_invalid_intent_before_evaluating_resources() {
        let mut invalid = intent();
        invalid.tenant_id.clear();
        assert_eq!(
            plan(&invalid, &[], "v1", NOW).unwrap_err(),
            PlannerError::InvalidIntent("tenant_id is required")
        );
    }

    #[test]
    fn canonical_plan_input_bytes_can_be_computed_before_attaching_commitment() {
        let mut preimage_intent = intent();
        preimage_intent.intent_commitment.clear();
        assert!(
            !canonical_plan_input_bytes(
                &preimage_intent,
                &[observation("host-01", Some(10))],
                "policy-v1",
                NOW
            )
            .unwrap()
            .is_empty()
        );

        // Runtime planning still requires the externally computed commitment.
        assert_eq!(
            plan(&preimage_intent, &[], "policy-v1", NOW).unwrap_err(),
            PlannerError::InvalidIntent("intent_commitment is required")
        );
    }

    #[test]
    fn canonical_plan_input_bytes_ignore_observation_order() {
        let candidates = vec![
            observation("host-03", Some(20)),
            observation("host-01", Some(10)),
            observation("host-02", Some(15)),
        ];
        let forward = canonical_plan_input_bytes(&intent(), &candidates, "policy-v1", NOW).unwrap();
        let reverse = canonical_plan_input_bytes(
            &intent(),
            &candidates.iter().cloned().rev().collect::<Vec<_>>(),
            "policy-v1",
            NOW,
        )
        .unwrap();
        assert_eq!(forward, reverse);
    }

    #[test]
    fn canonical_plan_input_bytes_bind_policy_version_and_planner_time() {
        let candidates = vec![observation("host-01", Some(10))];
        let base = canonical_plan_input_bytes(&intent(), &candidates, "policy-v1", NOW).unwrap();
        let new_policy =
            canonical_plan_input_bytes(&intent(), &candidates, "policy-v2", NOW).unwrap();
        let new_time =
            canonical_plan_input_bytes(&intent(), &candidates, "policy-v1", NOW + 1).unwrap();
        assert_ne!(base, new_policy);
        assert_ne!(base, new_time);
    }

    #[test]
    fn canonical_plan_input_bytes_reject_duplicate_provider_resource_pairs() {
        let candidate = observation("host-01", Some(10));
        assert!(matches!(
            canonical_plan_input_bytes(
                &intent(),
                &[candidate.clone(), candidate],
                "policy-v1",
                NOW
            ),
            Err(PlannerError::DuplicateObservation { .. })
        ));
    }

    #[test]
    fn canonical_intent_bytes_ignore_set_order_but_preserve_preference_order() {
        let original = intent();
        let mut reordered_sets = original.clone();
        reordered_sets.allowed_regions = vec!["us-east".into(), "eu-west".into()];
        let mut same_sets = original.clone();
        same_sets.allowed_regions = vec!["eu-west".into(), "us-east".into()];
        assert_eq!(
            canonical_workspace_intent_bytes(&same_sets),
            canonical_workspace_intent_bytes(&reordered_sets)
        );

        let mut reordered_preferences = same_sets.clone();
        reordered_preferences
            .preferences
            .preferred_regions
            .reverse();
        assert_ne!(
            canonical_workspace_intent_bytes(&same_sets),
            canonical_workspace_intent_bytes(&reordered_preferences)
        );
    }

    #[test]
    fn canonical_observation_bytes_ignore_set_order_and_commitment_self_reference() {
        let original = observation("host-01", Some(12));
        let mut reordered = original.clone();
        reordered.tenant_allowlist = vec!["tenant-b".into(), "tenant-a".into()];
        let mut same = original.clone();
        same.tenant_allowlist = vec!["tenant-a".into(), "tenant-b".into()];
        same.capabilities = vec!["gpu.vulkan".into(), "audio.opus".into()];
        reordered.capabilities = vec!["audio.opus".into(), "gpu.vulkan".into()];

        assert_eq!(
            canonical_resource_observation_bytes(&same),
            canonical_resource_observation_bytes(&reordered)
        );

        let mut commitment_changed = same.clone();
        commitment_changed.observation_commitment = "different-commitment".into();
        assert_eq!(
            canonical_resource_observation_bytes(&same),
            canonical_resource_observation_bytes(&commitment_changed)
        );

        let mut source_changed = same.clone();
        source_changed.source = "libvirt://different-host".into();
        assert_ne!(
            canonical_resource_observation_bytes(&same),
            canonical_resource_observation_bytes(&source_changed)
        );
    }

    #[test]
    fn canonical_intent_bytes_exclude_self_commitment_but_bind_tenant_and_scope() {
        let original = intent();
        let mut changed_commitment = original.clone();
        changed_commitment.intent_commitment = "external-digest-value".into();
        assert_eq!(
            canonical_workspace_intent_bytes(&original),
            canonical_workspace_intent_bytes(&changed_commitment)
        );

        let mut changed_tenant = original.clone();
        changed_tenant.tenant_id = "tenant-b".into();
        assert_ne!(
            canonical_workspace_intent_bytes(&original),
            canonical_workspace_intent_bytes(&changed_tenant)
        );
    }

    fn reservation_book(capacity: u64) -> ReservationLedger {
        let mut book = ReservationLedger::default();
        book.define_capacity("provider-a", "resource-01", capacity)
            .unwrap();
        book
    }

    fn reserve(
        book: &mut ReservationLedger,
        request_id: &str,
        resource_id: &str,
        units: u64,
        lease_expires_at_ms: u64,
    ) -> Result<ReserveResult, ReservationError> {
        book.reserve(
            request_id,
            "provider-a",
            resource_id,
            units,
            10,
            lease_expires_at_ms,
        )
    }

    fn dispatch(book: &mut ReservationLedger, request_id: &str) -> Result<bool, ReservationError> {
        book.begin_provider_dispatch(request_id, 19)
    }

    fn reconcile(
        book: &mut ReservationLedger,
        request_id: &str,
        outcome: ProviderOutcome,
        commitment: &str,
    ) -> Result<ReservationState, ReservationError> {
        book.reconcile(request_id, outcome, commitment)
    }

    #[test]
    fn reservation_replay_is_idempotent_for_the_same_request() {
        let mut book = reservation_book(4);
        assert_eq!(
            reserve(&mut book, "op-1", "resource-01", 2, 100).unwrap(),
            ReserveResult::Created
        );
        assert_eq!(
            book.reserve("op-1", "provider-a", "resource-01", 2, 20, 200)
                .unwrap(),
            ReserveResult::Existing(ReservationState::Held)
        );
        assert_eq!(book.used_units("provider-a", "resource-01"), 2);
    }

    #[test]
    fn same_id_with_different_provider_resource_or_units_is_rejected() {
        let mut book = reservation_book(4);
        reserve(&mut book, "op-1", "resource-01", 2, 100).unwrap();
        assert_eq!(
            book.reserve("op-1", "provider-a", "resource-01", 3, 10, 100),
            Err(ReservationError::IdempotencyConflict)
        );
        assert_eq!(
            book.reserve("op-1", "provider-b", "resource-01", 2, 10, 100),
            Err(ReservationError::IdempotencyConflict)
        );
    }

    #[test]
    fn provider_resource_identity_separates_equal_resource_names() {
        let mut book = reservation_book(4);
        book.define_capacity("provider-b", "resource-01", 4)
            .unwrap();
        reserve(&mut book, "op-a", "resource-01", 4, 100).unwrap();
        book.reserve("op-b", "provider-b", "resource-01", 4, 10, 100)
            .unwrap();

        assert_eq!(book.used_units("provider-a", "resource-01"), 4);
        assert_eq!(book.used_units("provider-b", "resource-01"), 4);
    }

    #[test]
    fn reservations_cannot_oversubscribe_capacity() {
        let mut book = reservation_book(3);
        reserve(&mut book, "op-1", "resource-01", 2, 100).unwrap();
        assert_eq!(
            reserve(&mut book, "op-2", "resource-01", 2, 100),
            Err(ReservationError::CapacityExceeded)
        );
    }

    #[test]
    fn only_undispatched_holds_expire_automatically() {
        let mut book = reservation_book(4);
        reserve(&mut book, "held", "resource-01", 1, 20).unwrap();
        reserve(&mut book, "dispatched", "resource-01", 1, 20).unwrap();
        book.begin_provider_dispatch("dispatched", 19).unwrap();

        assert_eq!(book.expire_held(20), vec!["held".to_string()]);
        assert_eq!(
            book.record("dispatched").unwrap().state,
            ReservationState::Dispatching
        );
        assert_eq!(book.used_units("provider-a", "resource-01"), 1);
    }

    #[test]
    fn expired_hold_cannot_cross_provider_dispatch_barrier() {
        let mut book = reservation_book(2);
        reserve(&mut book, "op-expired", "resource-01", 2, 20).unwrap();
        assert_eq!(
            book.begin_provider_dispatch("op-expired", 20),
            Err(ReservationError::LeaseExpired)
        );
        assert_eq!(
            book.record("op-expired").unwrap().state,
            ReservationState::Expired
        );
        assert_eq!(book.used_units("provider-a", "resource-01"), 0);
    }

    #[test]
    fn unknown_after_dispatch_retains_capacity_and_blocks_retry() {
        let mut book = reservation_book(2);
        reserve(&mut book, "op-1", "resource-01", 2, 20).unwrap();
        assert!(dispatch(&mut book, "op-1").unwrap());
        book.mark_unknown("op-1").unwrap();
        assert_eq!(book.used_units("provider-a", "resource-01"), 2);
        assert_eq!(
            book.begin_provider_dispatch("op-1", 20),
            Err(ReservationError::UnknownRequiresReconciliation)
        );
        assert_eq!(
            reserve(&mut book, "op-2", "resource-01", 1, 30),
            Err(ReservationError::CapacityExceeded)
        );
    }

    #[test]
    fn reconcile_requires_and_retains_a_provider_outcome_commitment() {
        let mut book = reservation_book(2);
        reserve(&mut book, "op-1", "resource-01", 2, 20).unwrap();
        dispatch(&mut book, "op-1").unwrap();
        book.mark_unknown("op-1").unwrap();
        assert_eq!(
            reconcile(&mut book, "op-1", ProviderOutcome::Committed, ""),
            Err(ReservationError::MissingOutcomeCommitment)
        );
        assert_eq!(
            reconcile(
                &mut book,
                "op-1",
                ProviderOutcome::Committed,
                "provider-outcome:receipt-1"
            )
            .unwrap(),
            ReservationState::Committed
        );
        let record = book.record("op-1").unwrap();
        assert_eq!(record.provider_outcome, Some(ProviderOutcome::Committed));
        assert_eq!(
            record.outcome_commitment.as_deref(),
            Some("provider-outcome:receipt-1")
        );
    }

    #[test]
    fn reconcile_committed_keeps_capacity_consumed_and_replay_is_exact() {
        let mut book = reservation_book(2);
        reserve(&mut book, "op-1", "resource-01", 2, 20).unwrap();
        dispatch(&mut book, "op-1").unwrap();
        book.mark_unknown("op-1").unwrap();
        assert_eq!(
            reconcile(
                &mut book,
                "op-1",
                ProviderOutcome::Committed,
                "provider-outcome:committed-1"
            )
            .unwrap(),
            ReservationState::Committed
        );
        assert_eq!(
            reconcile(
                &mut book,
                "op-1",
                ProviderOutcome::Committed,
                "provider-outcome:committed-1"
            )
            .unwrap(),
            ReservationState::Committed
        );
        assert_eq!(
            reconcile(
                &mut book,
                "op-1",
                ProviderOutcome::Committed,
                "provider-outcome:conflicting"
            ),
            Err(ReservationError::InvalidTransition)
        );
        assert_eq!(book.used_units("provider-a", "resource-01"), 2);
    }

    #[test]
    fn reconcile_not_committed_releases_capacity_with_evidence() {
        let mut book = reservation_book(2);
        reserve(&mut book, "op-1", "resource-01", 2, 20).unwrap();
        dispatch(&mut book, "op-1").unwrap();
        book.mark_unknown("op-1").unwrap();
        reconcile(
            &mut book,
            "op-1",
            ProviderOutcome::NotCommitted,
            "provider-outcome:not-committed-1",
        )
        .unwrap();
        assert_eq!(book.used_units("provider-a", "resource-01"), 0);
        assert_eq!(
            reserve(&mut book, "op-2", "resource-01", 2, 30).unwrap(),
            ReserveResult::Created
        );
    }

    #[test]
    fn committed_outcome_cannot_be_rewritten_as_not_committed() {
        let mut book = reservation_book(2);
        reserve(&mut book, "op-1", "resource-01", 1, 20).unwrap();
        dispatch(&mut book, "op-1").unwrap();
        reconcile(
            &mut book,
            "op-1",
            ProviderOutcome::Committed,
            "provider-outcome:committed",
        )
        .unwrap();
        assert_eq!(
            reconcile(
                &mut book,
                "op-1",
                ProviderOutcome::NotCommitted,
                "provider-outcome:not-committed"
            ),
            Err(ReservationError::InvalidTransition)
        );
    }

    #[test]
    fn committed_capacity_release_requires_and_retains_release_commitment() {
        let mut book = reservation_book(2);
        reserve(&mut book, "op-1", "resource-01", 2, 20).unwrap();
        dispatch(&mut book, "op-1").unwrap();
        reconcile(
            &mut book,
            "op-1",
            ProviderOutcome::Committed,
            "provider-outcome:committed",
        )
        .unwrap();
        assert_eq!(
            book.release_committed("op-1", ""),
            Err(ReservationError::MissingReleaseCommitment)
        );
        book.release_committed("op-1", "provider-release:receipt-1")
            .unwrap();
        assert_eq!(
            book.record("op-1")
                .unwrap()
                .release_observation_commitment
                .as_deref(),
            Some("provider-release:receipt-1")
        );
        // Exact release replay is idempotent; a different terminal receipt is not.
        book.release_committed("op-1", "provider-release:receipt-1")
            .unwrap();
        assert_eq!(
            book.release_committed("op-1", "provider-release:conflicting"),
            Err(ReservationError::InvalidTransition)
        );
        assert_eq!(book.used_units("provider-a", "resource-01"), 0);
    }

    #[test]
    fn concurrent_reservation_calls_are_serializable_under_one_lock() {
        let book = Arc::new(Mutex::new(reservation_book(8)));
        let mut workers = Vec::new();

        for index in 0..64 {
            let book = Arc::clone(&book);
            workers.push(thread::spawn(move || {
                let mut guard = book.lock().unwrap();
                guard.reserve(
                    &format!("op-{index}"),
                    "provider-a",
                    "resource-01",
                    1,
                    10,
                    100,
                )
            }));
        }

        let mut created = 0;
        let mut rejected = 0;
        for worker in workers {
            match worker.join().unwrap() {
                Ok(ReserveResult::Created) => created += 1,
                Err(ReservationError::CapacityExceeded) => rejected += 1,
                other => panic!("unexpected reservation result: {other:?}"),
            }
        }

        assert_eq!(created, 8);
        assert_eq!(rejected, 56);
        assert_eq!(
            book.lock().unwrap().used_units("provider-a", "resource-01"),
            8
        );
    }
}
