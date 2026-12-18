//! Bounded exact multi-workspace assignment over the single-workspace
//! eligibility contract. This is a deterministic plan-only reference model;
//! it does not reserve resources or call a provider.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::{
    PlanDecision, PlannerError, ResourceIdentity, ResourceObservation, ResourceVector,
    WorkspaceIntent, canonical_resource_observation_bytes, canonical_workspace_intent_bytes,
    plan, validate_intent, write_string, write_u64,
};

pub const MAX_BATCH_WORKSPACES: usize = 6;
pub const MAX_BATCH_RESOURCES: usize = 12;
pub const MAX_BATCH_SEARCH_NODES: usize = 250_000;
pub const MAX_BATCH_PARETO_ALTERNATIVES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchObjective {
    /// Minimize the sum of per-workspace estimated latency, then minimize the
    /// number of active provider/resources, then maximize residual headroom.
    /// Soft region/provider ranks are applied only after latency ties.
    LatencyFirst,
    /// Minimize the number of active provider/resources, then aggregate
    /// latency, then maximize residual headroom.
    /// Soft region/provider ranks are applied after active-resource and latency ties.
    PackFirst,
    /// Return all non-dominated complete assignments within the fixed bound.
    /// Dimensions: latency (min), active resources (min), residual headroom (max).
    ParetoFrontier,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchAssignment {
    pub intent_id: String,
    pub resource: ResourceIdentity,
    pub estimated_latency_ms: Option<u32>,
    pub preferred_region_rank: u32,
    pub preferred_provider_rank: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatchMetrics {
    /// Unknown latency contributes u32::MAX per workspace; unknown_count is
    /// reported separately and can never look like a zero-latency candidate.
    pub aggregate_latency_ms: u64,
    pub unknown_latency_count: usize,
    pub aggregate_preferred_region_rank: u64,
    pub aggregate_preferred_provider_rank: u64,
    pub active_resource_count: usize,
    /// Sum of normalized free CPU, memory and GPU fractions over active
    /// resources. Greater values preserve more residual capacity.
    pub residual_headroom_ppm: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchPlanAlternative {
    /// Sorted by intent_id for deterministic comparison.
    pub assignments: Vec<BatchAssignment>,
    pub metrics: BatchMetrics,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchUnassignedReason {
    NoIndividuallyEligibleResource,
    BlockedByOtherIneligibleIntent,
    AggregateCapacityConflict,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchUnassignedWorkspace {
    pub intent_id: String,
    pub reason: BatchUnassignedReason,
    pub rejected_candidates: Vec<super::RejectedCandidate>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchPlacementDecision {
    pub policy_version: String,
    pub generated_at_ms: u64,
    pub objective: BatchObjective,
    /// Set for latency-first/pack-first. Pareto mode returns a frontier instead.
    pub selected: Option<BatchPlanAlternative>,
    pub pareto_frontier: Vec<BatchPlanAlternative>,
    /// v0.1 is all-or-nothing: no partial assignment is returned as a plan.
    pub unassigned: Vec<BatchUnassignedWorkspace>,
    pub search_nodes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BatchPlannerError {
    EmptyBatch,
    WorkspaceLimitExceeded { count: usize, limit: usize },
    ResourceLimitExceeded { count: usize, limit: usize },
    InvalidPolicyVersion,
    DuplicateIntentId(String),
    DuplicateResourceIdentity(ResourceIdentity),
    MissingCandidateResource(ResourceIdentity),
    SearchNodeLimitExceeded { visited: usize, limit: usize },
    ParetoAlternativeLimitExceeded { count: usize, limit: usize },
    WorkspacePlannerError { intent_id: String, error: PlannerError },
}

#[derive(Clone, Debug)]
struct CandidateRef {
    resource_index: usize,
    resource: ResourceIdentity,
    latency_ms: Option<u32>,
    preferred_region_rank: u32,
    preferred_provider_rank: u32,
}

#[derive(Clone, Debug)]
struct ResourceState {
    capacity: ResourceVector,
    initial_free: ResourceVector,
}

#[derive(Clone, Debug)]
struct Search<'a> {
    intents: &'a [WorkspaceIntent],
    candidate_lists: &'a [Vec<CandidateRef>],
    resources: &'a [ResourceState],
    remaining: Vec<ResourceVector>,
    active_counts: Vec<usize>,
    current: Vec<BatchAssignment>,
    objective: BatchObjective,
    search_nodes: usize,
    best: Option<BatchPlanAlternative>,
    frontier: Vec<BatchPlanAlternative>,
}

/// Canonical, domain-separated bytes for a complete batch planning input.
///
/// Intent commitments are excluded from their own preimages, allowing an
/// external caller to compute them before runtime admission. Batch objective,
/// policy version, planner time, ordered intent IDs and sorted observation
/// identities are all bound. This creates bytes only; it does not hash/sign.
pub fn canonical_batch_plan_input_bytes(
    intents: &[WorkspaceIntent],
    observations: &[ResourceObservation],
    policy_version: &str,
    now_ms: u64,
    objective: BatchObjective,
) -> Result<Vec<u8>, BatchPlannerError> {
    if intents.is_empty() {
        return Err(BatchPlannerError::EmptyBatch);
    }
    if intents.len() > MAX_BATCH_WORKSPACES {
        return Err(BatchPlannerError::WorkspaceLimitExceeded {
            count: intents.len(),
            limit: MAX_BATCH_WORKSPACES,
        });
    }
    if observations.len() > MAX_BATCH_RESOURCES {
        return Err(BatchPlannerError::ResourceLimitExceeded {
            count: observations.len(),
            limit: MAX_BATCH_RESOURCES,
        });
    }
    if policy_version.trim().is_empty() {
        return Err(BatchPlannerError::InvalidPolicyVersion);
    }

    let mut ordered_intents = intents.to_vec();
    ordered_intents.sort_by(|a, b| a.intent_id.cmp(&b.intent_id));
    let mut intent_ids = BTreeSet::new();
    for intent in &ordered_intents {
        if !intent_ids.insert(intent.intent_id.clone()) {
            return Err(BatchPlannerError::DuplicateIntentId(intent.intent_id.clone()));
        }
        validate_intent(intent).map_err(|error| BatchPlannerError::WorkspacePlannerError {
            intent_id: intent.intent_id.clone(),
            error,
        })?;
    }

    let mut ordered_observations = observations.to_vec();
    ordered_observations.sort_by(|a, b| {
        (&a.provider_id, &a.resource_id).cmp(&(&b.provider_id, &b.resource_id))
    });
    let mut identities = BTreeSet::new();
    for observation in &ordered_observations {
        let identity = ResourceIdentity {
            provider_id: observation.provider_id.clone(),
            resource_id: observation.resource_id.clone(),
        };
        if !identities.insert(identity.clone()) {
            return Err(BatchPlannerError::DuplicateResourceIdentity(identity));
        }
    }

    let mut out = b"xenia.workspace.batch-plan-input\0v1".to_vec();
    write_string(&mut out, policy_version);
    write_u64(&mut out, now_ms);
    out.push(match objective {
        BatchObjective::LatencyFirst => 0,
        BatchObjective::PackFirst => 1,
        BatchObjective::ParetoFrontier => 2,
    });

    write_u64(&mut out, ordered_intents.len() as u64);
    for intent in &ordered_intents {
        let bytes = canonical_workspace_intent_bytes(intent);
        write_u64(&mut out, bytes.len() as u64);
        out.extend_from_slice(&bytes);
    }

    write_u64(&mut out, ordered_observations.len() as u64);
    for observation in &ordered_observations {
        let bytes = canonical_resource_observation_bytes(observation);
        write_u64(&mut out, bytes.len() as u64);
        out.extend_from_slice(&bytes);
    }

    Ok(out)
}

pub fn plan_batch(
    intents: &[WorkspaceIntent],
    observations: &[ResourceObservation],
    policy_version: &str,
    now_ms: u64,
    objective: BatchObjective,
) -> Result<BatchPlacementDecision, BatchPlannerError> {
    if intents.is_empty() {
        return Err(BatchPlannerError::EmptyBatch);
    }
    if intents.len() > MAX_BATCH_WORKSPACES {
        return Err(BatchPlannerError::WorkspaceLimitExceeded {
            count: intents.len(),
            limit: MAX_BATCH_WORKSPACES,
        });
    }
    if observations.len() > MAX_BATCH_RESOURCES {
        return Err(BatchPlannerError::ResourceLimitExceeded {
            count: observations.len(),
            limit: MAX_BATCH_RESOURCES,
        });
    }
    if policy_version.trim().is_empty() {
        return Err(BatchPlannerError::InvalidPolicyVersion);
    }

    let mut ordered_intents = intents.to_vec();
    ordered_intents.sort_by(|a, b| a.intent_id.cmp(&b.intent_id));
    let mut intent_ids = BTreeSet::new();
    for intent in &ordered_intents {
        if !intent_ids.insert(intent.intent_id.clone()) {
            return Err(BatchPlannerError::DuplicateIntentId(intent.intent_id.clone()));
        }
    }

    let mut ordered_observations = observations.to_vec();
    ordered_observations.sort_by(|a, b| {
        (&a.provider_id, &a.resource_id).cmp(&(&b.provider_id, &b.resource_id))
    });
    let mut resource_indices = BTreeMap::new();
    let mut resources = Vec::with_capacity(ordered_observations.len());
    for observation in &ordered_observations {
        let identity = ResourceIdentity {
            provider_id: observation.provider_id.clone(),
            resource_id: observation.resource_id.clone(),
        };
        if resource_indices.contains_key(&identity) {
            return Err(BatchPlannerError::DuplicateResourceIdentity(identity));
        }
        let index = resources.len();
        resource_indices.insert(identity.clone(), index);
        resources.push(ResourceState {
            capacity: observation.capacity,
            initial_free: ResourceVector {
                cpu_millicores: observation
                    .capacity
                    .cpu_millicores
                    .saturating_sub(observation.reserved.cpu_millicores),
                memory_bytes: observation
                    .capacity
                    .memory_bytes
                    .saturating_sub(observation.reserved.memory_bytes),
                gpu_units: observation
                    .capacity
                    .gpu_units
                    .saturating_sub(observation.reserved.gpu_units),
            },
        });
    }

    let mut candidate_lists = Vec::with_capacity(ordered_intents.len());
    let mut individual_plans: Vec<PlanDecision> = Vec::with_capacity(ordered_intents.len());
    for intent in &ordered_intents {
        let individual = plan(intent, &ordered_observations, policy_version, now_ms).map_err(
            |error| BatchPlannerError::WorkspacePlannerError {
                intent_id: intent.intent_id.clone(),
                error,
            },
        )?;
        let mut candidates = individual
            .ranked_candidates
            .iter()
            .map(|candidate| {
                let resource = ResourceIdentity {
                    provider_id: candidate.provider_id.clone(),
                    resource_id: candidate.resource_id.clone(),
                };
                let resource_index = resource_indices
                    .get(&resource)
                    .copied()
                    .ok_or_else(|| BatchPlannerError::MissingCandidateResource(resource.clone()))?;
                Ok(CandidateRef {
                    resource_index,
                    resource,
                    latency_ms: candidate.estimated_latency_ms,
                    preferred_region_rank: candidate.preferred_region_rank,
                    preferred_provider_rank: candidate.preferred_provider_rank,
                })
            })
            .collect::<Result<Vec<_>, BatchPlannerError>>()?;
        candidates.sort_by(|a, b| a.resource.cmp(&b.resource));
        candidate_lists.push(candidates);
        individual_plans.push(individual);
    }

    if candidate_lists.iter().any(Vec::is_empty) {
        let has_ineligible = candidate_lists.iter().any(Vec::is_empty);
        let unassigned = ordered_intents
            .iter()
            .zip(individual_plans.iter())
            .map(|(intent, individual)| {
                let reason = if individual.ranked_candidates.is_empty() {
                    BatchUnassignedReason::NoIndividuallyEligibleResource
                } else if has_ineligible {
                    BatchUnassignedReason::BlockedByOtherIneligibleIntent
                } else {
                    BatchUnassignedReason::AggregateCapacityConflict
                };
                BatchUnassignedWorkspace {
                    intent_id: intent.intent_id.clone(),
                    reason,
                    rejected_candidates: individual.rejected_candidates.clone(),
                }
            })
            .collect();

        return Ok(BatchPlacementDecision {
            policy_version: policy_version.to_owned(),
            generated_at_ms: now_ms,
            objective,
            selected: None,
            pareto_frontier: Vec::new(),
            unassigned,
            search_nodes: 0,
        });
    }

    let initial_remaining = resources.iter().map(|resource| resource.initial_free).collect();
    let mut search = Search {
        intents: &ordered_intents,
        candidate_lists: &candidate_lists,
        resources: &resources,
        remaining: initial_remaining,
        active_counts: vec![0; resources.len()],
        current: Vec::with_capacity(ordered_intents.len()),
        objective,
        search_nodes: 0,
        best: None,
        frontier: Vec::new(),
    };
    search.visit(0)?;

    let selected = match objective {
        BatchObjective::LatencyFirst | BatchObjective::PackFirst => search.best,
        BatchObjective::ParetoFrontier => None,
    };
    let mut pareto_frontier = search.frontier;
    pareto_frontier.sort_by(alternative_tiebreak);
    let unassigned = if selected.is_none() && pareto_frontier.is_empty() {
        ordered_intents
            .iter()
            .map(|intent| BatchUnassignedWorkspace {
                intent_id: intent.intent_id.clone(),
                reason: BatchUnassignedReason::AggregateCapacityConflict,
                rejected_candidates: Vec::new(),
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(BatchPlacementDecision {
        policy_version: policy_version.to_owned(),
        generated_at_ms: now_ms,
        objective,
        selected,
        pareto_frontier,
        unassigned,
        search_nodes: search.search_nodes,
    })
}

impl Search<'_> {
    fn visit(&mut self, workspace_index: usize) -> Result<(), BatchPlannerError> {
        if workspace_index == self.intents.len() {
            let alternative = self.make_alternative();
            match self.objective {
                BatchObjective::LatencyFirst | BatchObjective::PackFirst => {
                    let replace = self
                        .best
                        .as_ref()
                        .is_none_or(|best| compare_alternatives(&alternative, best, self.objective) == Ordering::Less);
                    if replace {
                        self.best = Some(alternative);
                    }
                }
                BatchObjective::ParetoFrontier => self.insert_frontier(alternative)?,
            }
            return Ok(());
        }

        // Copy candidate values before recursion so the search can mutably
        // update its residual capacities without aliasing candidate storage.
        let candidates = self.candidate_lists[workspace_index].clone();
        let intent_id = self.intents[workspace_index].intent_id.clone();
        let demand = self.intents[workspace_index].minimum_resources;

        for candidate in candidates {
            self.search_nodes += 1;
            if self.search_nodes > MAX_BATCH_SEARCH_NODES {
                return Err(BatchPlannerError::SearchNodeLimitExceeded {
                    visited: self.search_nodes,
                    limit: MAX_BATCH_SEARCH_NODES,
                });
            }

            let index = candidate.resource_index;
            let before = self.remaining[index];
            if !fits(demand, before) {
                continue;
            }

            self.remaining[index] = subtract(before, demand);
            self.active_counts[index] += 1;
            self.current.push(BatchAssignment {
                intent_id: intent_id.clone(),
                resource: candidate.resource,
                estimated_latency_ms: candidate.latency_ms,
                preferred_region_rank: candidate.preferred_region_rank,
                preferred_provider_rank: candidate.preferred_provider_rank,
            });

            self.visit(workspace_index + 1)?;

            self.current.pop();
            self.active_counts[index] -= 1;
            self.remaining[index] = before;
        }

        Ok(())
    }

    fn make_alternative(&self) -> BatchPlanAlternative {
        let mut aggregate_latency_ms = 0u64;
        let mut unknown_latency_count = 0usize;
        let mut aggregate_preferred_region_rank = 0u64;
        let mut aggregate_preferred_provider_rank = 0u64;
        for assignment in &self.current {
            aggregate_preferred_region_rank = aggregate_preferred_region_rank
                .saturating_add(u64::from(assignment.preferred_region_rank));
            aggregate_preferred_provider_rank = aggregate_preferred_provider_rank
                .saturating_add(u64::from(assignment.preferred_provider_rank));
            match assignment.estimated_latency_ms {
                Some(latency) => {
                    aggregate_latency_ms =
                        aggregate_latency_ms.saturating_add(u64::from(latency));
                }
                None => {
                    unknown_latency_count += 1;
                    aggregate_latency_ms =
                        aggregate_latency_ms.saturating_add(u64::from(u32::MAX));
                }
            }
        }

        let mut active_resource_count = 0usize;
        let mut residual_headroom_ppm = 0u64;
        for (index, count) in self.active_counts.iter().enumerate() {
            if *count == 0 {
                continue;
            }
            active_resource_count += 1;
            let remaining = self.remaining[index];
            let capacity = self.resources[index].capacity;
            residual_headroom_ppm = residual_headroom_ppm
                .saturating_add(ratio(remaining.cpu_millicores, capacity.cpu_millicores))
                .saturating_add(ratio(remaining.memory_bytes, capacity.memory_bytes))
                .saturating_add(ratio(remaining.gpu_units, capacity.gpu_units));
        }

        BatchPlanAlternative {
            assignments: self.current.clone(),
            metrics: BatchMetrics {
                aggregate_latency_ms,
                unknown_latency_count,
                aggregate_preferred_region_rank,
                aggregate_preferred_provider_rank,
                active_resource_count,
                residual_headroom_ppm,
            },
        }
    }

    fn insert_frontier(
        &mut self,
        candidate: BatchPlanAlternative,
    ) -> Result<(), BatchPlannerError> {
        for existing in &mut self.frontier {
            if existing.metrics == candidate.metrics {
                if alternative_tiebreak(&candidate, existing) == Ordering::Less {
                    *existing = candidate;
                }
                return Ok(());
            }
            if dominates_metrics(existing.metrics, candidate.metrics) {
                return Ok(());
            }
        }
        self.frontier
            .retain(|existing| !dominates_metrics(candidate.metrics, existing.metrics));
        self.frontier.push(candidate);
        if self.frontier.len() > MAX_BATCH_PARETO_ALTERNATIVES {
            return Err(BatchPlannerError::ParetoAlternativeLimitExceeded {
                count: self.frontier.len(),
                limit: MAX_BATCH_PARETO_ALTERNATIVES,
            });
        }
        Ok(())
    }
}

fn fits(demand: ResourceVector, remaining: ResourceVector) -> bool {
    demand.cpu_millicores <= remaining.cpu_millicores
        && demand.memory_bytes <= remaining.memory_bytes
        && demand.gpu_units <= remaining.gpu_units
}

fn subtract(remaining: ResourceVector, demand: ResourceVector) -> ResourceVector {
    ResourceVector {
        cpu_millicores: remaining.cpu_millicores - demand.cpu_millicores,
        memory_bytes: remaining.memory_bytes - demand.memory_bytes,
        gpu_units: remaining.gpu_units - demand.gpu_units,
    }
}

fn ratio(remaining: u64, capacity: u64) -> u64 {
    if capacity == 0 {
        0
    } else {
        ((remaining as u128 * 1_000_000) / capacity as u128) as u64
    }
}

fn compare_alternatives(
    a: &BatchPlanAlternative,
    b: &BatchPlanAlternative,
    objective: BatchObjective,
) -> Ordering {
    let metric_order = match objective {
        BatchObjective::LatencyFirst => a
            .metrics
            .aggregate_latency_ms
            .cmp(&b.metrics.aggregate_latency_ms)
            .then_with(|| a.metrics.unknown_latency_count.cmp(&b.metrics.unknown_latency_count))
            .then_with(|| a.metrics.aggregate_preferred_region_rank.cmp(&b.metrics.aggregate_preferred_region_rank))
            .then_with(|| a.metrics.aggregate_preferred_provider_rank.cmp(&b.metrics.aggregate_preferred_provider_rank))
            .then_with(|| a.metrics.active_resource_count.cmp(&b.metrics.active_resource_count))
            .then_with(|| b.metrics.residual_headroom_ppm.cmp(&a.metrics.residual_headroom_ppm)),
        BatchObjective::PackFirst => a
            .metrics
            .active_resource_count
            .cmp(&b.metrics.active_resource_count)
            .then_with(|| a.metrics.aggregate_latency_ms.cmp(&b.metrics.aggregate_latency_ms))
            .then_with(|| a.metrics.unknown_latency_count.cmp(&b.metrics.unknown_latency_count))
            .then_with(|| a.metrics.aggregate_preferred_region_rank.cmp(&b.metrics.aggregate_preferred_region_rank))
            .then_with(|| a.metrics.aggregate_preferred_provider_rank.cmp(&b.metrics.aggregate_preferred_provider_rank))
            .then_with(|| b.metrics.residual_headroom_ppm.cmp(&a.metrics.residual_headroom_ppm)),
        BatchObjective::ParetoFrontier => Ordering::Equal,
    };
    metric_order.then_with(|| alternative_tiebreak(a, b))
}

fn dominates_metrics(a: BatchMetrics, b: BatchMetrics) -> bool {
    let no_worse = a.aggregate_latency_ms <= b.aggregate_latency_ms
        && a.unknown_latency_count <= b.unknown_latency_count
        && a.aggregate_preferred_region_rank <= b.aggregate_preferred_region_rank
        && a.aggregate_preferred_provider_rank <= b.aggregate_preferred_provider_rank
        && a.active_resource_count <= b.active_resource_count
        && a.residual_headroom_ppm >= b.residual_headroom_ppm;
    let strictly_better = a.aggregate_latency_ms < b.aggregate_latency_ms
        || a.unknown_latency_count < b.unknown_latency_count
        || a.aggregate_preferred_region_rank < b.aggregate_preferred_region_rank
        || a.aggregate_preferred_provider_rank < b.aggregate_preferred_provider_rank
        || a.active_resource_count < b.active_resource_count
        || a.residual_headroom_ppm > b.residual_headroom_ppm;
    no_worse && strictly_better
}

fn alternative_tiebreak(
    a: &BatchPlanAlternative,
    b: &BatchPlanAlternative,
) -> Ordering {
    a.assignments
        .iter()
        .map(|assignment| (
            &assignment.intent_id,
            &assignment.resource.provider_id,
            &assignment.resource.resource_id,
        ))
        .cmp(
            b.assignments
                .iter()
                .map(|assignment| (
                    &assignment.intent_id,
                    &assignment.resource.provider_id,
                    &assignment.resource.resource_id,
                )),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NodeHealth, Objective, PlacementPreferences};

    const NOW: u64 = 10_000;

    fn intent(id: &str, demand: ResourceVector) -> WorkspaceIntent {
        WorkspaceIntent {
            intent_id: id.to_owned(),
            intent_commitment: format!("fixture:intent:{id}"),
            tenant_id: "tenant-a".into(),
            allowed_regions: vec!["eu-west".into()],
            required_security_domain: Some("confidential".into()),
            required_capabilities: vec!["gpu.vulkan".into()],
            minimum_resources: demand,
            max_observation_age_ms: 5_000,
            max_estimated_latency_ms: Some(200),
            preferences: PlacementPreferences {
                objective: Objective::LatencyFirst,
                preferred_regions: vec!["eu-west".into()],
                preferred_providers: vec!["provider-a".into()],
            },
        }
    }

    fn resource(
        provider: &str,
        id: &str,
        cpu: u64,
        memory: u64,
        gpu: u64,
        latency: u32,
    ) -> ResourceObservation {
        ResourceObservation {
            provider_id: provider.into(),
            resource_id: id.into(),
            tenant_allowlist: vec!["tenant-a".into()],
            region: "eu-west".into(),
            security_domain: "confidential".into(),
            capabilities: vec!["gpu.vulkan".into()],
            health: NodeHealth::Ready,
            observed_at_ms: NOW - 100,
            max_age_ms: 2_000,
            source: format!("provider://{provider}"),
            observation_commitment: format!("fixture:observation:{provider}:{id}"),
            estimated_latency_ms: Some(latency),
            capacity: ResourceVector {
                cpu_millicores: cpu,
                memory_bytes: memory,
                gpu_units: gpu,
            },
            reserved: ResourceVector::default(),
        }
    }

    fn demand(cpu: u64, memory: u64, gpu: u64) -> ResourceVector {
        ResourceVector {
            cpu_millicores: cpu,
            memory_bytes: memory,
            gpu_units: gpu,
        }
    }

    fn brute_force_oracle(
        intents: &[WorkspaceIntent],
        observations: &[ResourceObservation],
        objective: BatchObjective,
    ) -> Option<BatchPlanAlternative> {
        let mut ordered_intents = intents.to_vec();
        ordered_intents.sort_by(|a, b| a.intent_id.cmp(&b.intent_id));

        let mut eligible_choices = Vec::new();
        for intent in &ordered_intents {
            let decision = plan(intent, observations, "policy-v1", NOW).unwrap();
            let choices = decision
                .ranked_candidates
                .iter()
                .map(|candidate| BatchAssignment {
                    intent_id: intent.intent_id.clone(),
                    resource: ResourceIdentity {
                        provider_id: candidate.provider_id.clone(),
                        resource_id: candidate.resource_id.clone(),
                    },
                    estimated_latency_ms: candidate.estimated_latency_ms,
                    preferred_region_rank: candidate.preferred_region_rank,
                    preferred_provider_rank: candidate.preferred_provider_rank,
                })
                .collect::<Vec<_>>();
            if choices.is_empty() {
                return None;
            }
            eligible_choices.push(choices);
        }

        fn enumerate(
            index: usize,
            ordered_intents: &[WorkspaceIntent],
            observations: &[ResourceObservation],
            choices: &[Vec<BatchAssignment>],
            current: &mut Vec<BatchAssignment>,
            best: &mut Option<BatchPlanAlternative>,
            objective: BatchObjective,
        ) {
            if index == choices.len() {
                let mut used = BTreeMap::<ResourceIdentity, ResourceVector>::new();
                let mut latency = 0u64;
                let mut unknown = 0usize;
                let mut region_rank = 0u64;
                let mut provider_rank = 0u64;

                for assignment in current.iter() {
                    let intent = ordered_intents
                        .iter()
                        .find(|intent| intent.intent_id == assignment.intent_id)
                        .unwrap();
                    let entry = used.entry(assignment.resource.clone()).or_default();
                    entry.cpu_millicores += intent.minimum_resources.cpu_millicores;
                    entry.memory_bytes += intent.minimum_resources.memory_bytes;
                    entry.gpu_units += intent.minimum_resources.gpu_units;

                    region_rank += u64::from(assignment.preferred_region_rank);
                    provider_rank += u64::from(assignment.preferred_provider_rank);
                    if let Some(value) = assignment.estimated_latency_ms {
                        latency += u64::from(value);
                    } else {
                        latency += u64::from(u32::MAX);
                        unknown += 1;
                    }
                }

                let mut active = 0usize;
                let mut headroom = 0u64;
                for (identity, demand) in used {
                    let observation = observations
                        .iter()
                        .find(|observation| {
                            observation.provider_id == identity.provider_id
                                && observation.resource_id == identity.resource_id
                        })
                        .unwrap();
                    let free_cpu = observation.capacity.cpu_millicores
                        - observation.reserved.cpu_millicores;
                    let free_memory = observation.capacity.memory_bytes
                        - observation.reserved.memory_bytes;
                    let free_gpu = observation.capacity.gpu_units
                        - observation.reserved.gpu_units;
                    if demand.cpu_millicores > free_cpu
                        || demand.memory_bytes > free_memory
                        || demand.gpu_units > free_gpu
                    {
                        return;
                    }
                    active += 1;
                    let remaining_cpu = free_cpu - demand.cpu_millicores;
                    let remaining_memory = free_memory - demand.memory_bytes;
                    let remaining_gpu = free_gpu - demand.gpu_units;
                    headroom += ratio(remaining_cpu, observation.capacity.cpu_millicores);
                    headroom += ratio(remaining_memory, observation.capacity.memory_bytes);
                    headroom += ratio(remaining_gpu, observation.capacity.gpu_units);
                }

                let mut assignments = current.clone();
                assignments.sort_by(|a, b| a.intent_id.cmp(&b.intent_id));
                let candidate = BatchPlanAlternative {
                    assignments,
                    metrics: BatchMetrics {
                        aggregate_latency_ms: latency,
                        unknown_latency_count: unknown,
                        aggregate_preferred_region_rank: region_rank,
                        aggregate_preferred_provider_rank: provider_rank,
                        active_resource_count: active,
                        residual_headroom_ppm: headroom,
                    },
                };

                let replace = best.as_ref().is_none_or(|known| {
                    let ordering = match objective {
                        BatchObjective::LatencyFirst => candidate.metrics.aggregate_latency_ms
                            .cmp(&known.metrics.aggregate_latency_ms)
                            .then(candidate.metrics.unknown_latency_count.cmp(&known.metrics.unknown_latency_count))
                            .then(candidate.metrics.aggregate_preferred_region_rank.cmp(&known.metrics.aggregate_preferred_region_rank))
                            .then(candidate.metrics.aggregate_preferred_provider_rank.cmp(&known.metrics.aggregate_preferred_provider_rank))
                            .then(candidate.metrics.active_resource_count.cmp(&known.metrics.active_resource_count))
                            .then(known.metrics.residual_headroom_ppm.cmp(&candidate.metrics.residual_headroom_ppm)),
                        BatchObjective::PackFirst => candidate.metrics.active_resource_count
                            .cmp(&known.metrics.active_resource_count)
                            .then(candidate.metrics.aggregate_latency_ms.cmp(&known.metrics.aggregate_latency_ms))
                            .then(candidate.metrics.unknown_latency_count.cmp(&known.metrics.unknown_latency_count))
                            .then(candidate.metrics.aggregate_preferred_region_rank.cmp(&known.metrics.aggregate_preferred_region_rank))
                            .then(candidate.metrics.aggregate_preferred_provider_rank.cmp(&known.metrics.aggregate_preferred_provider_rank))
                            .then(known.metrics.residual_headroom_ppm.cmp(&candidate.metrics.residual_headroom_ppm)),
                        BatchObjective::ParetoFrontier => Ordering::Equal,
                    };
                    ordering.then_with(|| alternative_tiebreak(&candidate, known)) == Ordering::Less
                });
                if replace {
                    *best = Some(candidate);
                }
                return;
            }

            for choice in &choices[index] {
                current.push(choice.clone());
                enumerate(
                    index + 1,
                    ordered_intents,
                    observations,
                    choices,
                    current,
                    best,
                    objective,
                );
                current.pop();
            }
        }

        let mut best = None;
        enumerate(
            0,
            &ordered_intents,
            observations,
            &eligible_choices,
            &mut Vec::new(),
            &mut best,
            objective,
        );
        best
    }

    #[test]
    fn exact_search_matches_independent_cartesian_oracle_on_small_instances() {
        for case in 0..24u64 {
            let resources = vec![
                resource(
                    "provider-a",
                    "node-a",
                    2_000 + (case % 3) * 1_000,
                    2_000 + (case % 2) * 1_000,
                    1 + (case % 2),
                    2 + (case % 7) as u32,
                ),
                resource(
                    "provider-b",
                    "node-b",
                    2_000 + (case % 4) * 500,
                    2_000 + (case % 3) * 500,
                    1 + ((case / 2) % 2),
                    3 + (case % 5) as u32,
                ),
                resource(
                    "provider-c",
                    "node-c",
                    3_000,
                    3_000,
                    2,
                    5 + (case % 4) as u32,
                ),
            ];
            let intents = vec![
                intent("workspace-a", demand(
                    1_000 + (case % 2) * 500,
                    1_000,
                    1,
                )),
                intent("workspace-b", demand(
                    1_000,
                    1_000 + ((case / 2) % 2) * 500,
                    1,
                )),
                intent("workspace-c", demand(
                    1_000,
                    1_000,
                    if case % 5 == 0 { 2 } else { 1 },
                )),
            ];

            for objective in [BatchObjective::LatencyFirst, BatchObjective::PackFirst] {
                let oracle = brute_force_oracle(&intents, &resources, objective);
                let actual = plan_batch(
                    &intents,
                    &resources,
                    "policy-v1",
                    NOW,
                    objective,
                )
                .unwrap()
                .selected;
                assert_eq!(actual, oracle, "oracle mismatch in case {case} for {objective:?}");
            }
        }
    }

    #[test]
    fn exact_oracle_supports_four_workspaces_and_six_resources() {
        let resources = (0..6)
            .map(|index| {
                resource(
                    &format!("provider-{}", index % 2),
                    &format!("node-{index}"),
                    4_000,
                    8_000,
                    2,
                    2 + index as u32,
                )
            })
            .collect::<Vec<_>>();
        let intents = (0..4)
            .map(|index| {
                intent(
                    &format!("workspace-{index}"),
                    demand(1_000 + index as u64 * 250, 1_000, 1),
                )
            })
            .collect::<Vec<_>>();

        for objective in [BatchObjective::LatencyFirst, BatchObjective::PackFirst] {
            let oracle = brute_force_oracle(&intents, &resources, objective);
            let actual = plan_batch(
                &intents,
                &resources,
                "policy-v1",
                NOW,
                objective,
            )
            .unwrap()
            .selected;
            assert_eq!(actual, oracle, "4x6 oracle mismatch for {objective:?}");
            assert!(actual.is_some());
        }
    }

    #[test]
    fn search_node_limit_returns_error_not_partial_assignment() {
        let resources = (0..MAX_BATCH_RESOURCES)
            .map(|index| {
                resource(
                    &format!("provider-{}", index % 3),
                    &format!("node-{index:02}"),
                    1_000,
                    1_000,
                    1,
                    index as u32 + 1,
                )
            })
            .collect::<Vec<_>>();
        let intents = (0..MAX_BATCH_WORKSPACES)
            .map(|index| {
                intent(
                    &format!("workspace-{index:02}"),
                    demand(1_000, 1_000, 1),
                )
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            plan_batch(
                &intents,
                &resources,
                "policy-v1",
                NOW,
                BatchObjective::LatencyFirst,
            ),
            Err(BatchPlannerError::SearchNodeLimitExceeded { .. })
        ));
    }

    #[test]
    fn canonical_batch_preimage_is_order_invariant_and_binds_policy_objective_and_time() {
        let mut a = intent("workspace-a", demand(1_000, 1_000, 1));
        let mut b = intent("workspace-b", demand(1_000, 1_000, 1));
        a.intent_commitment.clear();
        b.intent_commitment.clear();
        let intents = vec![b.clone(), a.clone()];
        let observations = vec![
            resource("provider-a", "node-2", 2_000, 2_000, 2, 5),
            resource("provider-a", "node-1", 2_000, 2_000, 2, 4),
        ];

        let forward = canonical_batch_plan_input_bytes(
            &intents,
            &observations,
            "policy-v1",
            NOW,
            BatchObjective::LatencyFirst,
        )
        .unwrap();
        let reverse = canonical_batch_plan_input_bytes(
            &intents.iter().cloned().rev().collect::<Vec<_>>(),
            &observations.iter().cloned().rev().collect::<Vec<_>>(),
            "policy-v1",
            NOW,
            BatchObjective::LatencyFirst,
        )
        .unwrap();
        assert_eq!(forward, reverse);

        let changed_policy = canonical_batch_plan_input_bytes(
            &intents,
            &observations,
            "policy-v2",
            NOW,
            BatchObjective::LatencyFirst,
        )
        .unwrap();
        let changed_objective = canonical_batch_plan_input_bytes(
            &intents,
            &observations,
            "policy-v1",
            NOW,
            BatchObjective::PackFirst,
        )
        .unwrap();
        let changed_time = canonical_batch_plan_input_bytes(
            &intents,
            &observations,
            "policy-v1",
            NOW + 1,
            BatchObjective::LatencyFirst,
        )
        .unwrap();
        assert_ne!(forward, changed_policy);
        assert_ne!(forward, changed_objective);
        assert_ne!(forward, changed_time);
    }

    #[test]
    fn batch_preimage_can_be_built_before_commitments_but_execution_cannot() {
        let mut request = intent("workspace-a", demand(1_000, 1_000, 1));
        request.intent_commitment.clear();
        let observations = vec![resource("provider-a", "node-1", 2_000, 2_000, 2, 4)];
        assert!(canonical_batch_plan_input_bytes(
            &[request.clone()],
            &observations,
            "policy-v1",
            NOW,
            BatchObjective::LatencyFirst,
        )
        .is_ok());
        assert!(matches!(
            plan_batch(
                &[request],
                &observations,
                "policy-v1",
                NOW,
                BatchObjective::LatencyFirst,
            ),
            Err(BatchPlannerError::WorkspacePlannerError { .. })
        ));
    }

    #[test]
    fn individually_feasible_workspaces_do_not_oversubscribe_shared_capacity() {
        let resources = vec![resource("provider-a", "node-1", 3_000, 3_000, 2, 5)];
        let intents = vec![
            intent("workspace-a", demand(2_000, 2_000, 1)),
            intent("workspace-b", demand(2_000, 2_000, 1)),
        ];
        let decision = plan_batch(
            &intents,
            &resources,
            "policy-v1",
            NOW,
            BatchObjective::LatencyFirst,
        ).unwrap();

        assert!(decision.selected.is_none());
        assert!(decision.pareto_frontier.is_empty());
        assert_eq!(decision.unassigned.len(), 2);
        assert!(decision.unassigned.iter().all(|workspace| {
            workspace.reason == BatchUnassignedReason::AggregateCapacityConflict
        }));
    }

    #[test]
    fn latency_first_optimizes_globally_instead_of_greedily_picking_the_same_node() {
        let resources = vec![
            resource("provider-a", "node-1", 1_000, 1_000, 1, 1),
            resource("provider-a", "node-2", 1_000, 1_000, 1, 3),
        ];
        let intents = vec![
            intent("workspace-a", demand(1_000, 1_000, 1)),
            intent("workspace-b", demand(1_000, 1_000, 1)),
        ];
        let decision = plan_batch(
            &intents,
            &resources,
            "policy-v1",
            NOW,
            BatchObjective::LatencyFirst,
        ).unwrap();

        let selected = decision.selected.unwrap();
        assert_eq!(selected.metrics.aggregate_latency_ms, 4);
        assert_eq!(
            selected.assignments.iter().map(|a| a.resource.resource_id.as_str()).collect::<Vec<_>>(),
            vec!["node-1", "node-2"]
        );
    }

    #[test]
    fn pack_first_uses_one_resource_when_aggregate_capacity_allows() {
        let resources = vec![
            resource("provider-a", "shared", 2_000, 2_000, 2, 5),
            resource("provider-a", "spare", 2_000, 2_000, 2, 10),
        ];
        let intents = vec![
            intent("workspace-a", demand(1_000, 1_000, 1)),
            intent("workspace-b", demand(1_000, 1_000, 1)),
        ];
        let decision = plan_batch(
            &intents,
            &resources,
            "policy-v1",
            NOW,
            BatchObjective::PackFirst,
        ).unwrap();

        let selected = decision.selected.unwrap();
        assert_eq!(selected.metrics.active_resource_count, 1);
        assert!(selected.assignments.iter().all(|a| a.resource.resource_id == "shared"));
    }

    #[test]
    fn pareto_frontier_preserves_latency_vs_consolidation_tradeoff() {
        let resources = vec![
            resource("provider-a", "slow-shared", 2_000, 2_000, 2, 20),
            resource("provider-a", "fast-a", 1_000, 1_000, 1, 2),
            resource("provider-a", "fast-b", 1_000, 1_000, 1, 2),
        ];
        let intents = vec![
            intent("workspace-a", demand(1_000, 1_000, 1)),
            intent("workspace-b", demand(1_000, 1_000, 1)),
        ];
        let decision = plan_batch(
            &intents,
            &resources,
            "policy-v1",
            NOW,
            BatchObjective::ParetoFrontier,
        ).unwrap();

        assert!(decision.selected.is_none());
        assert!(decision.pareto_frontier.iter().any(|alt| {
            alt.metrics.active_resource_count == 1
                && alt.metrics.aggregate_latency_ms == 40
        }));
        assert!(decision.pareto_frontier.iter().any(|alt| {
            alt.metrics.active_resource_count == 2
                && alt.metrics.aggregate_latency_ms == 4
        }));
    }

    #[test]
    fn soft_provider_preference_breaks_equal_objective_tie() {
        let mut request = intent("workspace-a", demand(1_000, 1_000, 1));
        request.preferences.preferred_providers =
            vec!["provider-b".into(), "provider-a".into()];
        let resources = vec![
            resource("provider-a", "node-a", 2_000, 2_000, 2, 5),
            resource("provider-b", "node-b", 2_000, 2_000, 2, 5),
        ];
        let decision = plan_batch(
            &[request],
            &resources,
            "policy-v1",
            NOW,
            BatchObjective::LatencyFirst,
        )
        .unwrap();

        let selected = decision.selected.unwrap();
        assert_eq!(selected.assignments.len(), 1);
        assert_eq!(
            selected.assignments[0].resource.provider_id,
            "provider-b"
        );
        assert_eq!(
            selected.assignments[0].preferred_provider_rank,
            0
        );
        assert_eq!(selected.metrics.aggregate_preferred_provider_rank, 0);
    }

    #[test]
    fn batch_result_is_invariant_to_intent_and_observation_order() {
        let resources = vec![
            resource("provider-a", "node-1", 2_000, 2_000, 2, 4),
            resource("provider-a", "node-2", 2_000, 2_000, 2, 5),
        ];
        let intents = vec![
            intent("workspace-z", demand(1_000, 1_000, 1)),
            intent("workspace-a", demand(1_000, 1_000, 1)),
        ];
        let forward = plan_batch(
            &intents,
            &resources,
            "policy-v1",
            NOW,
            BatchObjective::LatencyFirst,
        ).unwrap();
        let reverse = plan_batch(
            &intents.iter().cloned().rev().collect::<Vec<_>>(),
            &resources.iter().cloned().rev().collect::<Vec<_>>(),
            "policy-v1",
            NOW,
            BatchObjective::LatencyFirst,
        ).unwrap();
        assert_eq!(forward, reverse);
    }

    #[test]
    fn duplicate_intent_and_resource_ids_fail_closed() {
        let resources = vec![resource("provider-a", "node-1", 2_000, 2_000, 2, 4)];
        let duplicate_intents = vec![
            intent("workspace-a", demand(1_000, 1_000, 1)),
            intent("workspace-a", demand(1_000, 1_000, 1)),
        ];
        assert_eq!(
            plan_batch(
                &duplicate_intents,
                &resources,
                "policy-v1",
                NOW,
                BatchObjective::LatencyFirst
            ),
            Err(BatchPlannerError::DuplicateIntentId("workspace-a".into()))
        );

        assert!(matches!(
            plan_batch(
                &[intent("workspace-a", demand(1_000, 1_000, 1))],
                &[resources[0].clone(), resources[0].clone()],
                "policy-v1",
                NOW,
                BatchObjective::LatencyFirst
            ),
            Err(BatchPlannerError::DuplicateResourceIdentity(_))
        ));
    }

    #[test]
    fn batch_bounds_fail_closed() {
        let resources = (0..=MAX_BATCH_RESOURCES)
            .map(|index| resource("provider-a", &format!("node-{index}"), 10_000, 10_000, 10, 1))
            .collect::<Vec<_>>();
        assert!(matches!(
            plan_batch(
                &[intent("workspace-a", demand(1_000, 1_000, 1))],
                &resources,
                "policy-v1",
                NOW,
                BatchObjective::LatencyFirst
            ),
            Err(BatchPlannerError::ResourceLimitExceeded { .. })
        ));
    }
}
