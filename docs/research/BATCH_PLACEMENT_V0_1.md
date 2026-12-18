# Deterministic Batch Workspace Placement v0.1

**Status:** bounded exact reference model and preregistration. No execution, provider mutation, durable reservation, or performance result is claimed.

**Parent workstream:** XENIA-WORKSPACE-001 (#568), PR #570.
**Batch workstream:** XENIA-BATCH-001 (#572).

## Thesis

A single-workspace placement result can be individually valid yet collectively impossible. When multiple workspaces compete for scarce GPU, CPU, memory, or failure-domain capacity, independently ranking every workspace can oversubscribe the same node or produce avoidable fragmentation.

The batch planner takes the already-authoritative single-workspace eligibility contract and solves a bounded shared-capacity assignment problem. It does not create a second permission, consent, identity, revocation, or provider API.

The paradigm shift is from **"score each workspace independently"** to **"plan a complete feasible assignment against shared resource constraints, then expose its objective vector and exact input commitment for independent reproduction."**

## Scope and architecture

```text
WorkspaceIntent[1..n] + ResourceObservation[1..m]
               |
               v
     Existing single-workspace plan()
               |
               v
     Individually eligible candidate sets
               |
               v
      Bounded exact assignment search
       /          |             \
      v           v              v
 shared CPU    shared RAM     shared GPU
      \           |              /
               v
    Complete feasible batch assignments
               |
               v
 Latency-first / Pack-first / Pareto frontier
               |
               v
  BatchPlacementDecision + policy + evidence refs
```

The output is a plan only. It is not a reservation, VM provisioning instruction, authorization grant, provider readiness result, or evidence that the workload has started successfully.

The model reuses:
- `WorkspaceIntent`, `ResourceObservation`, and hard eligibility checks from `xenia-workspace-model`;
- provider/resource-pair identities;
- the canonical intent, observation and batch-input byte encoders;
- the provider/resource-scoped reservation lifecycle model, which remains separate from this planner.

## Bounded exact solver

The v0.1 bounds are explicit:

| Bound | Value |
|---|---:|
| Workspaces per batch | 6 |
| Candidate resources | 12 |
| Search nodes | 250,000 |
| Pareto alternatives retained | 128 |

The search enumerates eligible assignments in stable order, subtracts each workspace's CPU/memory/GPU demand from the selected resource's residual capacity, and backtracks when any dimension cannot fit. It returns a complete batch or an explicit unassigned result; it does not return a silently partial assignment.

When the search-node or Pareto bound is exceeded, it returns an explicit error. It never silently truncates the search, returns a non-optimal answer as exact, or increases the bound without a versioned change.

This is a small reference solver, not a global scheduler. For larger batches, a future heuristic may be added—but it must be compared against this exact bounded oracle on the overlap where the oracle can run.

## Objective vectors

No weighted scalar score is used.

### Latency-first

Minimize, lexicographically:
1. aggregate estimated latency;
2. count of unknown latency samples (unknown is never treated as zero; it carries a maximal penalty);
3. aggregate preferred-region rank;
4. aggregate preferred-provider rank;
5. active provider/resource count;
6. maximize residual CPU/memory/GPU headroom.

### Pack-first

Minimize:
1. active provider/resource count;
2. aggregate estimated latency;
3. unknown-latency count;
4. aggregate preferred-region rank;
5. aggregate preferred-provider rank;
6. maximize residual headroom.

Soft preferences break ties after the declared primary objective. They never override hard constraints. Preferred-region and preferred-provider ranks are retained on each assignment and reported as separate aggregate metrics.

### Pareto frontier

Returns non-dominated complete assignments across:
- aggregate latency (minimize);
- unknown latency count (minimize);
- active provider/resource count (minimize);
- aggregate preference ranks (minimize);
- remaining normalized CPU/memory/GPU headroom (maximize).

Assignments with identical objective vectors collapse to one deterministic lexical representative. If the frontier exceeds the fixed 128 alternative bound, the planner returns an explicit error.

## Independent exact oracle

The module contains a test-only Cartesian-product oracle. It independently:
1. obtains each workspace's individually eligible choices;
2. enumerates the product of those candidate lists;
3. computes aggregate resource use from the original demand vectors;
4. rejects assignments that exceed any resource dimension;
5. constructs the objective vector and selects the deterministic best complete assignment.

The oracle cross-check fixture iterates 24 deterministic three-workspace/three-resource cases plus a four-workspace/six-resource case for both latency-first and pack-first. It also tests that the 250,000-node cap returns an explicit error rather than a partial result. This is an independent search shape from the production reference DFS, but shares the single-workspace eligibility contract and objective definition. The test has been authored; it has not been compiled or executed in this environment.

This is not a proof of global optimality beyond the published bounds. It is a cross-check for the exact search on a small synthetic corpus.

## Canonical batch input

`canonical_batch_plan_input_bytes` produces a domain-separated byte preimage containing:
- policy version;
- planner time;
- batch objective;
- sorted intent IDs and each canonical intent preimage;
- observations sorted by `(provider_id, resource_id)` and each canonical observation preimage.

The intent self-commitment is excluded from the intent's own preimage, so the caller can compute the commitment first and attach it before `plan_batch` runtime admission. Duplicate intent IDs and provider/resource identities fail closed.

The byte encoder does not hash, sign, verify, normalize Unicode, authenticate timestamps, verify provider truth, or implement a cross-language canonicalization standard. Those are separate future work.

## Raw-sample harness

The example `crates/xenia-workspace-model/examples/batch_placement_bench.rs` emits one CSV row per measured run. Default command:

```sh
cargo run --release -p xenia-workspace-model --example batch_placement_bench -- --workspace-sizes 1,2,4,6 --resource-sizes 2,4,6,12 --iterations 5
```

The harness runs latency-first and pack-first, with one warm-up per size/objective pair. Each sample records elapsed nanoseconds, search-node count, assignment count, active-resource count, aggregate latency, or an explicit `search_bound` / `planner_error` outcome. It measures the in-memory exact solver only; it excludes provider discovery, reservations, VM lifecycle, network calls and workflow readiness. The harness is authored but not executed; no sample or p95 result is claimed.

## Current Kubernetes parity boundary

Kubernetes' 2026 workload-aware scheduling work is an important baseline. Its current documentation describes Gang Scheduling as beta in v1.37 and Topology-Aware Workload Scheduling as beta in v1.38. The v1.37 release announcement also describes Workload/PodGroup APIs, shared DRA ResourceClaims for PodGroups, Workload-Aware Preemption, and CompositePodGroup support for multi-level topology constraints.

Xenia v0.1 currently matches only a narrow subset: bounded all-or-nothing feasibility across a set of independent workspace requests and shared CPU/memory/GPU capacity. It does **not** implement:
- minimum-count gang semantics;
- PodGroup-like lifecycle or preemption;
- topology placement domains, NUMA/rack/zone affinity or co-location;
- shared DRA-style claims;
- distributed reservation or bind cycles;
- priority/fairness queues.

Do not describe the all-or-nothing batch plan as novel relative to Kubernetes. The intended differentiation is a small, provider-neutral, replayable plan with canonical input preimages and explicit evidence/UNKNOWN boundaries, not a broader scheduler feature set. Topology, group lifecycle, fairness and reserve/bind integration are next-stage work.

## Correctness invariants

- Hard tenant, region, security-domain, capability, health, freshness, resource-capacity and required latency constraints are enforced before global assignment.
- No assignment oversubscribes CPU, memory or GPU on a provider/resource pair.
- Same resource names at different providers are distinct resources.
- Identical canonical inputs and policy version produce identical batch outputs regardless of input order.
- Duplicate intent IDs and duplicate provider/resource observations are rejected.
- One workspace gets at most one resource in v0.1; split placement is out of scope.
- The planner does not reserve capacity or mutate providers.
- Provider dispatch timeouts remain UNKNOWN in the separate reservation lifecycle; no blind retry is introduced.
- A full batch is returned or the batch is explicitly unassigned. No silently partial success.

## Benchmark plan

The machine-readable corpus is `benchmarks/batch-placement-v0.1.json`. It is `preregistered_unmeasured`.

The initial corpus covers:
- 1/2/4/6 workspaces;
- 1/2/4/6/12 resources;
- heterogeneous CPU/memory/GPU demands;
- scarce GPU and shared-resource contention;
- hard tenant, region, security, capability, health, and freshness negatives;
- latency/packing trade-offs;
- input-order determinism;
- Pareto alternatives and bound overflow;
- exact Cartesian-oracle comparisons;
- provider/resource duplicate identity;
- search-node limit and unknown-latency behavior.

Report separate correctness and performance axes:
- hard-constraint violations and aggregate oversubscription (both zero);
- exact complete-batch rate and unassigned reasons;
- objective vector, aggregate/per-workspace latency and unknown counts;
- active resource count, utilization, stranded capacity and fragmentation;
- GPU occupancy, tenant fairness and failure-domain concentration;
- placement churn as resource observations change;
- search nodes, p50/p95/p99/max, CPU time, RSS, allocations and throughput;
- regret of any future heuristic versus the exact oracle for cases inside the oracle's bound.

Do not calculate a single unweighted "scheduler quality" score. Zero oversubscription, tenant/residency violations, and stale-resource selection are non-compensatory invariants. For a future heuristic compared against the exact oracle, preregistered targets are: ≤1% relative aggregate-latency regret for latency-first; zero active-resource-count gap and ≤1% secondary latency regret for pack-first; and 100% exact Pareto-frontier objective-vector coverage. These are future acceptance targets, not current results. Any hard-constraint violation remains a hard failure regardless of regret.

## Industry comparison

| System | Relevant mature concept | Matched Xenia comparison |
|---|---|---|
| Kubernetes Scheduler Framework + Workload APIs | Filter, Score, Reserve, Permit, Bind; Gang Scheduling (beta in v1.37); Topology-Aware Workload Scheduling (beta in v1.38) | Compare all-or-nothing group feasibility, shared capacity and topology-scoped placement; do not claim group scheduling novelty |
| Nomad | Feasibility, bin-pack, affinity/spread, plan queue conflicts | Compare resource packing, placement conflict handling and replan churn |
| OpenStack Placement | Resource-provider inventories, traits, allocation candidates/claims | Compare provider/resource identity, aggregate capacity and allocation claim semantics |
| Karpenter | Node provisioning/consolidation, scheduling constraints and disruption budgets | Compare scale-out/consolidation decisions only after Xenia has a provider lifecycle adapter |

These systems have broader production scope and different measurement boundaries. Xenia must compare pinned versions against identical intent/resource snapshots and objective semantics. A bounded in-memory Rust reference solver cannot be called faster or better than a networked scheduler/control plane.

Sources:
- Kubernetes Scheduling Framework: https://kubernetes.io/docs/concepts/scheduling-eviction/scheduling-framework/
- Kubernetes scheduler configuration: https://kubernetes.io/docs/reference/scheduling/config/
- Nomad scheduling process: https://developer.hashicorp.com/nomad/docs/concepts/scheduling/how-scheduling-works
- Nomad job scheduling, bin-pack/affinity/spread: https://developer.hashicorp.com/nomad/docs/job-scheduling
- OpenStack Placement API: https://docs.openstack.org/api-ref/placement/
- Karpenter scheduling: https://karpenter.sh/docs/concepts/scheduling/
- Karpenter disruption/consolidation: https://karpenter.sh/docs/concepts/disruption/

## Next steps

1. Compile and execute the reference solver and its Cartesian oracle on the pinned Rust 1.96 CI toolchain.
2. Add topology-domain constraints (rack/zone/NUMA/GPU locality) and compare directly with Kubernetes v1.38 Topology-Aware Scheduling.
3. Add minimum-count gang semantics and group lifecycle states, comparing with Kubernetes v1.37 Gang Scheduling; keep all-or-nothing as one policy mode.
4. Add reproducible raw-sample batch timing and search-node telemetry; publish exact oracle fixtures and decisions.
5. Prototype a heuristic only after the exact baseline is stable; report regret, feasibility, fragmentation and fairness separately.
6. Integrate a durable reservation coordinator only after provider idempotency and crash semantics are defined.
7. Connect read-only libvirt inventory and independently verify observation commitments before any lifecycle mutation is considered.
