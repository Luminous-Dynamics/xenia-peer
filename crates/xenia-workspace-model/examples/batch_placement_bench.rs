//! Raw-sample harness for the bounded exact batch placement reference solver.
//!
//! Run:
//! cargo run --release -p xenia-workspace-model --example batch_placement_bench --
//!   --workspace-sizes 1,2,4,6 --resource-sizes 2,4,6,12 --iterations 5
//!
//! This measures the in-memory exact planner over synthetic already-collected
//! observations. It excludes provider discovery, reservations, VM lifecycle,
//! remote calls and workflow readiness. A search-bound error is a valid
//! benchmark outcome and is never converted into a partial placement.

use std::env;
use std::process::ExitCode;
use std::time::Instant;

use xenia_workspace_model::{
    BatchObjective, BatchPlannerError, NodeHealth, Objective, PlacementPreferences,
    ResourceObservation, ResourceVector, WorkspaceIntent, plan_batch,
};

const NOW_MS: u64 = 10_000;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("batch_placement_bench: {error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), String> {
    let (workspace_sizes, resource_sizes, iterations) = parse_args()?;
    if workspace_sizes.is_empty() || resource_sizes.is_empty() || iterations == 0 {
        return Ok(());
    }

    let parallelism = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1);
    println!(
        "# metadata,os={},arch={},parallelism={},profile={},package_version={},rustc_version={}",
        env::consts::OS,
        env::consts::ARCH,
        parallelism,
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        env!("CARGO_PKG_VERSION"),
        option_env!("RUSTC_VERSION").unwrap_or("not-provided")
    );
    println!(
        "record_type,objective,workspaces,resources,iteration,elapsed_ns,search_nodes,assigned,active_resources,aggregate_latency_ms,outcome"
    );

    for objective in [BatchObjective::LatencyFirst, BatchObjective::PackFirst] {
        for &workspace_count in &workspace_sizes {
            for &resource_count in &resource_sizes {
                let intents = build_intents(workspace_count);
                let observations = build_observations(resource_count);

                // A single warm-up is excluded from the measured population.
                let _ = plan_batch(
                    &intents,
                    &observations,
                    "batch-placement-bench-v0.1",
                    NOW_MS,
                    objective,
                );

                for iteration in 0..iterations {
                    let started = Instant::now();
                    let result = plan_batch(
                        &intents,
                        &observations,
                        "batch-placement-bench-v0.1",
                        NOW_MS,
                        objective,
                    );
                    let elapsed_ns = started.elapsed().as_nanos();

                    match result {
                        Ok(decision) => {
                            if let Some(selected) = decision.selected {
                                println!(
                                    "sample,{},{},{},{},{},{},{},{},{},complete",
                                    objective_name(objective),
                                    workspace_count,
                                    resource_count,
                                    iteration,
                                    elapsed_ns,
                                    decision.search_nodes,
                                    selected.assignments.len(),
                                    selected.metrics.active_resource_count,
                                    selected.metrics.aggregate_latency_ms
                                );
                            } else {
                                println!(
                                    "sample,{},{},{},{},{},{},0,0,0,unassigned",
                                    objective_name(objective),
                                    workspace_count,
                                    resource_count,
                                    iteration,
                                    elapsed_ns,
                                    decision.search_nodes
                                );
                            }
                        }
                        Err(error) => {
                            let outcome = match error {
                                BatchPlannerError::SearchNodeLimitExceeded { .. } => "search_bound",
                                BatchPlannerError::ParetoAlternativeLimitExceeded { .. } => {
                                    "pareto_bound"
                                }
                                _ => "planner_error",
                            };
                            println!(
                                "sample,{},{},{},{},{},0,0,0,0,{}",
                                objective_name(objective),
                                workspace_count,
                                resource_count,
                                iteration,
                                elapsed_ns,
                                outcome
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn parse_args() -> Result<(Vec<usize>, Vec<usize>, usize), String> {
    let mut workspace_sizes = vec![1, 2, 4, 6];
    let mut resource_sizes = vec![2, 4, 6, 12];
    let mut iterations = 5usize;
    let mut args = env::args().skip(1);

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--workspace-sizes" => {
                workspace_sizes = parse_sizes(
                    &args.next().ok_or("--workspace-sizes requires a list")?,
                    1,
                    6,
                )?;
            }
            "--resource-sizes" => {
                resource_sizes = parse_sizes(
                    &args.next().ok_or("--resource-sizes requires a list")?,
                    1,
                    12,
                )?;
            }
            "--iterations" => {
                let raw = args.next().ok_or("--iterations requires a value")?;
                iterations = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid iteration count: {raw}"))?;
                if iterations == 0 || iterations > 1_000 {
                    return Err(format!("iteration count out of range: {iterations}"));
                }
            }
            "--help" | "-h" => {
                println!("batch_placement_bench [--workspace-sizes 1,2,4,6] [--resource-sizes 2,4,6,12] [--iterations 5]");
                return Ok((Vec::new(), Vec::new(), 0));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok((workspace_sizes, resource_sizes, iterations))
}

fn parse_sizes(value: &str, min: usize, max: usize) -> Result<Vec<usize>, String> {
    let mut values = value
        .split(',')
        .map(|raw| {
            let parsed = raw
                .parse::<usize>()
                .map_err(|_| format!("invalid size: {raw}"))?;
            if parsed < min || parsed > max {
                return Err(format!("size outside {min}..={max}: {parsed}"));
            }
            Ok(parsed)
        })
        .collect::<Result<Vec<_>, String>>()?;
    values.sort_unstable();
    values.dedup();
    Ok(values)
}

fn build_intents(count: usize) -> Vec<WorkspaceIntent> {
    (0..count)
        .map(|index| WorkspaceIntent {
            intent_id: format!("workspace-{index:02}"),
            intent_commitment: format!("fixture:intent:{index:02}"),
            tenant_id: if index % 3 == 0 {
                "tenant-a".into()
            } else {
                "tenant-b".into()
            },
            allowed_regions: vec!["eu-west".into(), "eu-central".into()],
            required_security_domain: Some("confidential".into()),
            required_capabilities: vec!["gpu.vulkan".into()],
            minimum_resources: ResourceVector {
                cpu_millicores: 1_000 + (index % 2) as u64 * 500,
                memory_bytes: (2 + (index % 3) as u64) * 1024 * 1024 * 1024,
                gpu_units: 1,
            },
            max_observation_age_ms: 5_000,
            max_estimated_latency_ms: Some(100),
            preferences: PlacementPreferences {
                objective: Objective::LatencyFirst,
                preferred_regions: vec!["eu-west".into(), "eu-central".into()],
                preferred_providers: vec!["provider-00".into(), "provider-01".into()],
            },
        })
        .collect()
}

fn build_observations(count: usize) -> Vec<ResourceObservation> {
    (0..count)
        .map(|index| {
            let provider = format!("provider-{:02}", index % 3);
            let resource = format!("node-{index:02}");
            ResourceObservation {
                provider_id: provider.clone(),
                resource_id: resource,
                tenant_allowlist: if index % 4 == 0 {
                    vec!["tenant-a".into(), "tenant-b".into()]
                } else if index % 2 == 0 {
                    vec!["tenant-a".into()]
                } else {
                    vec!["tenant-b".into()]
                },
                region: if index % 2 == 0 {
                    "eu-west".into()
                } else {
                    "eu-central".into()
                },
                security_domain: "confidential".into(),
                capabilities: vec!["gpu.vulkan".into()],
                health: NodeHealth::Ready,
                observed_at_ms: NOW_MS - 100 - (index % 100) as u64,
                max_age_ms: 3_000,
                source: format!("benchmark-provider://{provider}"),
                observation_commitment: format!("fixture:observation:{index:02}"),
                estimated_latency_ms: Some(3 + (index % 20) as u32),
                capacity: ResourceVector {
                    cpu_millicores: 6_000,
                    memory_bytes: 16 * 1024 * 1024 * 1024,
                    gpu_units: 4,
                },
                reserved: ResourceVector::default(),
            }
        })
        .collect()
}

fn objective_name(objective: BatchObjective) -> &'static str {
    match objective {
        BatchObjective::LatencyFirst => "latency_first",
        BatchObjective::PackFirst => "pack_first",
        BatchObjective::ParetoFrontier => "pareto",
    }
}
