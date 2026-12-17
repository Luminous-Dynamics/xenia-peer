# Workspace Lifecycle and Deterministic Placement v0.1

Status: reference model and benchmark preregistration. No provider mutation, VM lifecycle integration, production reservation service, or measured performance claim.

## Thesis

Xenia should not compete with Kubernetes, Nomad, or OpenStack by rebuilding a generic scheduler. It should add a narrower, auditable workspace decision layer that can select a suitable execution resource while preserving the existing Xenia/Mycelix boundaries for consent, delegated authority, revocation, effects, and evidence.

The key shift is from **"scheduler picked a host"** to **"an independent reviewer can reproduce why this resource was eligible, why alternatives were rejected, what observations were considered, which policy version was applied, and what happened after the plan was submitted."**

## Scope of this slice

- Provider-neutral WorkspaceIntent and ResourceObservation reference types.
- Hard eligibility gates before any preference ranking.
- Deterministic ranking with explicit latency-first, pack-first, or Pareto-frontier objectives.
- Rejection reasons and opaque observation commitments in every plan.
- A pure Rust, standard-library-only reference crate.
- An in-memory reservation transition model for idempotency, dispatch ambiguity, UNKNOWN, and reconciliation.
- Read-only KVM/libvirt discovery as the first adapter contract; plan-only output only.

Explicitly out of scope: VM creation/deletion, host mutation, shell execution, credential collection, authorization issuance, consent bypass, global scheduling, provider billing, and claims of production readiness.

## Architecture

```text
WorkspaceIntent + policy version
            |
            v
 Provider adapters (read-only)
            |
            v
 ResourceObservation + source + freshness + commitment
            |
            v
 Hard eligibility filter
 (tenant, region, security, health, age, capacity, capability, latency)
            |
            v
 Deterministic objective / Pareto frontier
            |
            v
 Explainable PlacementPlan
 (selected + ranked alternatives + rejection reasons + commitments)
            |
            v
 [future, separately authorized] reservation coordinator
            |
            v
 provider lifecycle adapter / verified readiness
```

Placement does not grant authority. A placement plan is not a permit, lease, provisioning instruction, or evidence that a workload is ready. The existing M1/Mycelix permission and effect gates remain authoritative.

## Paradigm shifts

### 1. Eligibility before optimization

Hard constraints are non-compensatory. No score, cost saving, locality advantage, or latency benefit can compensate for wrong tenant, wrong residency region, insufficient security domain, stale/unknown inventory, unavailable hardware, or inadequate capacity.

This resembles Kubernetes' Filter-before-Score workflow and OpenStack Placement's required resource/trait filtering. Xenia should make the gate result portable and independently reproducible, not hide it inside a weighted score.

### 2. Uncertainty is a first-class result

Each observation has a source, collector-assigned observation time, maximum age, provider/resource identity, and opaque commitment. The canonical intent commitment is required and copied into the plan; each observation commitment is retained with the provider/resource identity it describes. Future-dated, stale, missing-source, or missing-commitment records are not silently treated as current. A required latency bound with unknown latency is a rejection, not an optimistic zero.

A provider adapter must not turn missing information into a permissive default.

### 3. Replace one magic score with policy-visible tradeoffs

A scheduler's scalar score can conceal tradeoffs and arbitrary weights. The reference model exposes latency-first, pack-first, and a non-dominated Pareto frontier. The policy version and exact tie-breaking are explicit. A user can see when a lower-latency resource costs more headroom, rather than trusting an opaque composite number.

The Pareto dimensions in v0.1 are preference ranks, estimated latency, and independently measured absolute post-placement CPU, memory, and GPU headroom. Greater remaining capacity is treated as resilience/future flexibility; latency and preference ranks are minimized. This keeps unlike resource dimensions separate instead of collapsing them into a utility scalar. Pack-first is a distinct objective that minimizes the transparent sum of normalized headroom ratios to prefer tighter fits. Latency-first and pack-first can therefore make different, explicit choices; the Pareto frontier preserves the latency-versus-remaining-capacity tradeoff. These are a research model; multi-resource, multi-workspace global optimization comes later.

### 4. Treat placement and lifecycle as separate state machines

The state chain is:

- discovery observation;
- eligibility decision;
- plan;
- reservation;
- provider dispatch;
- provider outcome;
- readiness observation;
- workflow-level success.

Reservation is not provisioning. Provisioning is not readiness. Readiness is not task success. A timeout after dispatch is UNKNOWN and must be reconciled by stable request identity; it must not be retried as a new provider effect.

The in-memory ReservationLedger is an executable transition reference only. Capacity is keyed by (provider_id, resource_id), and every provider outcome/release commitment is retained as an opaque string. It is not durable, distributed, cryptographically verified, or a production capacity authority.

### 5. Make every decision replayable

A plan carries the canonical intent commitment, policy version, generated-at time, ranked eligible resources, rejection reasons, and observation evidence references bound to provider/resource identity. An independent evaluator should be able to reconstruct the exact decision from the canonical intent, policy, and observations.

The model treats commitments as opaque strings. It does not canonicalize or cryptographically verify them; an independent canonical serializer/evidence verifier must validate intent and observation bytes before this can become a trusted production path. Collector timestamps must share the clock domain used by the planner.

### 6. Preserve domain ownership

- Xenia M1 owns support-session consent and lane permissions.
- Mycelix owns delegated authority, lineage, and authority freshness.
- Xenia effect owners own commit/revocation serialization and operation receipts.
- This workstream owns resource eligibility, placement explanation, and workspace lifecycle planning.
- Nixward owns managed host configuration and host mutation.

No parallel authority schema is introduced.

## Reference industry comparison

| System | Established approach | What Xenia should reuse | Intended distinction |
|---|---|---|---|
| Kubernetes Scheduler Framework | PreFilter, Filter, PostFilter, PreScore, Score, Reserve, Permit, PreBind, Bind, PostBind extension points | Separate feasibility from ranking; explicit reserve/bind boundary | Portable plan evidence, freshness and source commitments, explicit UNKNOWN semantics across provider effects |
| Nomad | Feasibility filtering followed by bin-pack scoring, affinity/spread, optimistic plan queue and conflict feedback | Resource fit, affinity/spread, conflict-aware plan/retry separation | Never collapse timeout-after-provider-dispatch into a fresh placement attempt; carry stable operation identity and reconciliation evidence |
| OpenStack Placement | Resource-provider inventory/usages, traits, allocation candidates and allocation claims | Quantitative resource classes, qualitative traits, provider trees | Explainable decision artifacts and an explicit boundary between a candidate and a committed allocation |
| libvirt/KVM | Domain inventory, host capabilities and read-only connection modes | Local first adapter; collect facts without mutating hypervisor state | Provider-specific facts normalized into the same provider-neutral observation contract |

Kubernetes' framework documents a scheduling cycle separate from binding, with filter and score phases and later reservation/binding hooks. Nomad documents filtering and ranking followed by a plan queue that handles concurrent resource conflicts. OpenStack Placement exposes allocation candidates and trait/resource-provider inventories. These are mature comparators, not direct performance competitors for this prototype.

## libvirt adapter contract

The first adapter is read-only:

1. Open the hypervisor connection using libvirt's read-only connection mode.
2. Enumerate domains and collect stable identifiers/state.
3. Read host capabilities XML for CPU topology/features, NUMA and relevant device inventory.
4. Collect storage/network information only where the provider can supply explicit freshness and capacity semantics.
5. Normalize facts into ResourceObservation with provider ID, resource ID, tenant scope, region/security labels, source URI/type, observation timestamp, validity horizon, and adapter version.
6. Never call domain create/destroy, device attach/detach, pool mutation, network mutation, or shell commands in this slice.

Do not build capacity claims from libvirt's legacy virNodeGetInfo CPU-frequency/topology fields: libvirt itself warns that this API may be inaccurate and recommends capabilities XML for topology. The Rust virt crate is a viable candidate adapter dependency, but it links against system libvirt development libraries. Keep it out of the core model crate and isolate it in a later optional provider crate.

## v0.1 model invariants

- Duplicate (provider_id, resource_id) observations abort the plan rather than allowing input order to select a winner.
- Tenant allowlist, allowed region, required security domain, required capabilities, resource capacity, health, observation freshness, and explicit latency ceiling are hard eligibility gates.
- Unknown latency fails an explicit latency budget.
- The same canonical input produces byte-equivalent semantic output regardless of input observation order.
- Rejection reasons are deterministic and machine-readable.
- Soft preferences do not change hard eligibility.
- Reservation IDs are idempotent: same ID/same resource/same units replays the existing state; same ID with changed meaning is rejected.
- A lease can expire only before provider dispatch. The dispatch barrier rechecks the lease against the current time and changes an expired hold to terminal Expired before returning an error.
- Dispatching/UNKNOWN reservations retain capacity until reconciliation. Terminal provider outcomes require a non-empty outcome commitment; exact receipt replay is idempotent, conflicting receipt replay is rejected. Releasing committed capacity requires a separate release-observation commitment.
- UNKNOWN cannot cross the dispatch barrier again.
- Committed provider work keeps capacity consumed in this reference model.

## Benchmark plan

The machine-readable corpus is in benchmarks/workspace-placement-v0.1.json. It is preregistered and unmeasured. A dependency-free raw-sample harness now exists at `crates/xenia-workspace-model/examples/placement_bench.rs`; run `cargo run --release -p xenia-workspace-model --example placement_bench -- --sizes 1000,10000,100000 --iterations 30`. It emits CSV per-iteration samples and p50/p95/p99/max summaries for latency-first and pack-first. It performs two warm-up iterations and measures the in-memory planner only; provider I/O, inventory collection, reservation persistence, workflow readiness, CPU time, RSS, allocations, and cold-start latency are not measured by this v0.1 harness. Its host metadata currently reports OS, architecture, available parallelism, build profile and package/compiler metadata where provided; hardware model, CPU governor and process affinity must be captured by the external runner before comparisons. Latency-first and pack-first use deterministic sorting. Exact pairwise Pareto analysis is deliberately bounded to 2,048 eligible candidates in v0.1 and returns an explicit planner error above that bound; it is never silently truncated. The 10k-resource regression fixture exercises the sorted objectives, not Pareto.

Correctness gates are non-compensatory:

- zero accepted hard-constraint violations;
- zero cross-tenant placements;
- zero selection from stale, future-dated, or provenance-incomplete observations;
- 100% deterministic output for permuted input order;
- 100% of rejected observations carry reason codes;
- zero capacity oversubscription in bounded reservation interleavings;
- zero blind retries after UNKNOWN;
- zero duplicate provider dispatches for a repeated request identity;
- 100% of plan outputs identify policy version and considered observation commitments.

Performance measurements, once the harness exists:

- 1k / 10k / 100k resource observations;
- cold and warm execution;
- 1 / 8 / 32 / 128 concurrent planners;
- 1 / 10 / 100 reservation contenders per resource;
- p50 / p95 / p99 / p99.9 / max decision latency;
- throughput, CPU time, RSS, allocations, bytes, candidate count, rejection count and Pareto-front size;
- observation age distribution, inventory churn and provider timeout rate;
- placement regret versus an exact offline oracle for bounded small cases;
- resource fragmentation, utilization, failure-domain concentration, decision stability/churn, and workflow time-to-ready.

Provisional engineering targets, not measurements: p95 below 5 ms for 1k observations and below 50 ms for 10k observations on a named reference host, with deterministic outputs. Recalibrate after a reproducible baseline exists. Do not compare an in-memory reference model with a networked control plane and call it a win.

## Canonical decision inputs

The reference model now provides three versioned, domain-separated byte encoders:

- `canonical_workspace_intent_bytes`: binds the intent identity, tenant, hard constraints, resource request, time/latency bounds, objective, and preferences.
- `canonical_resource_observation_bytes`: binds provider/resource identity, sorted tenant/capability sets, region/security/health, observation time and age policy, source, latency, capacity, and reservations.
- `canonical_plan_input_bytes`: binds the policy version, planner time, canonical intent bytes, and all canonical observation bytes sorted by provider/resource identity. Duplicate provider/resource pairs fail closed.

Each encoding has a distinct NUL-separated `v1` domain label. Fields use fixed order; strings are length-prefixed UTF-8; integers are big-endian; optional fields have explicit presence tags; enums have explicit numeric tags. Set-valued fields are sorted and deduplicated, while preference lists preserve order because order changes policy semantics. The self-referential intent/observation commitment fields are excluded from their own preimages. `canonical_plan_input_bytes` binds the policy version, planner time, canonical intent preimage, and all canonical observations sorted by `(provider_id, resource_id)`; duplicate provider/resource pairs fail closed. This lets an external caller hash/sign the exact plan input before attaching the resulting intent commitment. Structural intent validation for preimage construction is separate from the runtime planner rule that requires a non-empty externally computed intent commitment.

These are byte encoders only. They do not hash, sign, verify source identity, authenticate timestamps, normalize Unicode, or attest that a provider's observation is true. The caller must hash/sign the returned bytes with an explicit algorithm and attach the result to a verifiable plan envelope. A cross-language canonicalization profile and independent verifier remain future work.

## Next slices

1. Integrate a read-only libvirt adapter crate behind an explicit feature and run it against test:///default plus a disposable KVM host.
2. Add a canonical, signed observation envelope and independent plan verifier; do not trust a string commitment supplied by the adapter.
3. Add deterministic multi-workspace batch placement with capacity conflicts and an exact small-instance oracle.
4. Add topology/failure-domain constraints and task-specific locality/latency measurements.
5. Add durable reservation persistence only after storage crash semantics and provider idempotency contracts are defined.
6. Run matched comparisons against Kubernetes scheduler plugin baselines, Nomad plan behavior, and OpenStack Placement allocation candidate semantics.

## Sources

- Kubernetes Scheduling Framework: https://kubernetes.io/docs/concepts/scheduling-eviction/scheduling-framework/
- Kubernetes Scheduler configuration and plugin extension points: https://kubernetes.io/docs/reference/scheduling/config/
- Nomad scheduling process: https://developer.hashicorp.com/nomad/docs/concepts/scheduling/how-scheduling-works
- Nomad bin-pack, affinity and spread: https://developer.hashicorp.com/nomad/docs/job-scheduling
- OpenStack Placement API: https://docs.openstack.org/api-ref/placement/
- libvirt API concepts: https://libvirt.org/api.html
- libvirt virsh read-only mode and capabilities guidance: https://www.libvirt.org/manpages/virsh.html
- libvirt host API caveat for virNodeGetInfo: https://libvirt.org/html/libvirt-libvirt-host.html
- Rust libvirt bindings: https://docs.rs/crate/virt/latest
