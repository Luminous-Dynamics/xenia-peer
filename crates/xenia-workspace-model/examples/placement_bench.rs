//! Reproducible raw-sample harness for the workspace placement reference model.
//!
//! Run with:
//! cargo run --release -p xenia-workspace-model --example placement_bench --
//!   --sizes 1000,10000,100000 --iterations 30
//!
//! This measures the in-memory planner only. It excludes provider I/O,
//! inventory collection, reservation transactions, readiness checks and
//! workflow completion. It emits raw CSV rows plus percentile summaries.

use std::env;
use std::process::ExitCode;
use std::time::Instant;

use xenia_workspace_model::{
    NodeHealth, Objective, PlacementPreferences, ResourceObservation, ResourceVector,
    WorkspaceIntent, plan,
};

const NOW_MS: u64 = 10_000;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("placement_bench: {error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), String> {
    let (sizes, iterations) = parse_args()?;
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
        "record_type,objective,resource_observations,iteration,elapsed_ns,eligible,rejected,p50_ns,p95_ns,p99_ns,max_ns,decisions_per_second,selected_provider,selected_resource"
    );

    for objective in [Objective::LatencyFirst, Objective::PackFirst] {
        for &size in &sizes {
            let request = intent(objective);
            let observations = build_observations(size);

            // Warm-up is explicit and excluded from the raw sample population.
            for _ in 0..2 {
                plan(
                    &request,
                    &observations,
                    "workspace-placement-bench-v0.1",
                    NOW_MS,
                )
                .map_err(|error| format!("warm-up failed: {error:?}"))?;
            }

            let mut samples = Vec::with_capacity(iterations);
            let mut eligible = 0usize;
            let mut rejected = 0usize;
            let mut selected_provider = String::new();
            let mut selected_resource = String::new();

            for iteration in 0..iterations {
                let started = Instant::now();
                let decision = plan(
                    &request,
                    &observations,
                    "workspace-placement-bench-v0.1",
                    NOW_MS,
                )
                .map_err(|error| format!("planner failed: {error:?}"))?;
                let elapsed_ns = started.elapsed().as_nanos();

                eligible = decision.ranked_candidates.len();
                rejected = decision.rejected_candidates.len();
                if let Some(candidate) = decision.selected {
                    selected_provider = candidate.provider_id;
                    selected_resource = candidate.resource_id;
                }
                samples.push(elapsed_ns);

                println!(
                    "sample,{},{},{},{},{},{},,,,,,,",
                    objective_name(objective),
                    size,
                    iteration,
                    elapsed_ns,
                    eligible,
                    rejected
                );
            }

            let p50 = percentile(&samples, 0.50);
            let p95 = percentile(&samples, 0.95);
            let p99 = percentile(&samples, 0.99);
            let max = samples.iter().copied().max().unwrap_or(0);
            let decisions_per_second = if p50 == 0 {
                0.0
            } else {
                1_000_000_000.0 / p50 as f64
            };

            println!(
                "summary,{},{},,{},{},{},{},{},{},{},{:.3},{},{}",
                objective_name(objective),
                size,
                0,
                eligible,
                rejected,
                p50,
                p95,
                p99,
                max,
                decisions_per_second,
                selected_provider,
                selected_resource
            );
        }
    }

    Ok(())
}

fn parse_args() -> Result<(Vec<usize>, usize), String> {
    let mut sizes = vec![1_000, 10_000, 100_000];
    let mut iterations = 30usize;
    let mut args = env::args().skip(1);

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--sizes" => {
                let value = args
                    .next()
                    .ok_or("--sizes requires a comma-separated list")?;
                sizes = value
                    .split(',')
                    .map(|part| {
                        let parsed = part
                            .parse::<usize>()
                            .map_err(|_| format!("invalid resource count: {part}"))?;
                        if parsed == 0 || parsed > 1_000_000 {
                            return Err(format!("resource count out of range: {parsed}"));
                        }
                        Ok(parsed)
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                if sizes.is_empty() {
                    return Err("--sizes must contain at least one value".into());
                }
            }
            "--iterations" => {
                let value = args.next().ok_or("--iterations requires a value")?;
                iterations = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid iteration count: {value}"))?;
                if iterations == 0 || iterations > 10_000 {
                    return Err(format!("iteration count out of range: {iterations}"));
                }
            }
            "--help" | "-h" => {
                println!("placement_bench [--sizes 1000,10000,100000] [--iterations 30]");
                return Ok((Vec::new(), 0));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    if sizes.is_empty() || iterations == 0 {
        return Ok((Vec::new(), 0));
    }
    Ok((sizes, iterations))
}

fn intent(objective: Objective) -> WorkspaceIntent {
    WorkspaceIntent {
        intent_id: "placement-bench-intent".into(),
        intent_commitment: "fixture:canonical-intent:placement-bench-v0.1".into(),
        tenant_id: "tenant-a".into(),
        allowed_regions: vec!["eu-west".into(), "eu-central".into()],
        required_security_domain: Some("confidential".into()),
        required_capabilities: vec!["gpu.vulkan".into()],
        minimum_resources: ResourceVector {
            cpu_millicores: 2_000,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            gpu_units: 1,
        },
        max_observation_age_ms: 5_000,
        max_estimated_latency_ms: Some(80),
        preferences: PlacementPreferences {
            objective,
            preferred_regions: vec!["eu-west".into(), "eu-central".into()],
            preferred_providers: vec!["provider-00".into(), "provider-01".into()],
        },
    }
}

fn build_observations(count: usize) -> Vec<ResourceObservation> {
    (0..count)
        .map(|index| {
            let provider_id = format!("provider-{:02}", index % 4);
            let resource_id = format!("resource-{index:06}");
            let tenant_allowlist = if index > 0 && index % 7 == 0 {
                vec!["tenant-b".into()]
            } else {
                vec!["tenant-a".into()]
            };
            let region = if index > 0 && index % 11 == 0 {
                "us-east"
            } else if index % 5 == 0 {
                "eu-central"
            } else {
                "eu-west"
            };
            let health = if index > 0 && index % 13 == 0 {
                NodeHealth::Degraded
            } else {
                NodeHealth::Ready
            };
            let capabilities = if index > 0 && index % 17 == 0 {
                Vec::new()
            } else {
                vec!["gpu.vulkan".into()]
            };
            let reserved = if index > 0 && index % 19 == 0 {
                ResourceVector {
                    cpu_millicores: 7_500,
                    memory_bytes: 15 * 1024 * 1024 * 1024,
                    gpu_units: 2,
                }
            } else {
                ResourceVector {
                    cpu_millicores: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu_units: 0,
                }
            };

            ResourceObservation {
                provider_id: provider_id.clone(),
                resource_id: resource_id.clone(),
                tenant_allowlist,
                region: region.into(),
                security_domain: "confidential".into(),
                capabilities,
                health,
                observed_at_ms: NOW_MS - 100 - (index % 100) as u64,
                max_age_ms: 3_000,
                source: format!("benchmark-provider://{provider_id}"),
                observation_commitment: format!("fixture:observation:{index:08}"),
                estimated_latency_ms: Some(5 + (index % 90) as u32),
                capacity: ResourceVector {
                    cpu_millicores: 8_000 + (index % 4) as u64 * 1_000,
                    memory_bytes: (16 + (index % 4) as u64) * 1024 * 1024 * 1024,
                    gpu_units: 2 + (index % 2) as u64,
                },
                reserved,
            }
        })
        .collect()
}

fn objective_name(objective: Objective) -> &'static str {
    match objective {
        Objective::LatencyFirst => "latency_first",
        Objective::PackFirst => "pack_first",
        Objective::ParetoFrontier => "pareto",
    }
}

fn percentile(samples: &[u128], percentile: f64) -> u128 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let rank = ((sorted.len() as f64 * percentile).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[rank]
}
