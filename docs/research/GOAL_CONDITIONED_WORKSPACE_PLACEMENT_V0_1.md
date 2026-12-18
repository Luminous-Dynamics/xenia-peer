# Goal-Conditioned Workspace Placement and Interaction SLOs v0.1

Status: research specification and benchmark preregistration. No runtime placement integration or comparative result is included.

Tracking: [#575 — goal-conditioned workspace placement](https://github.com/Luminous-Dynamics/xenia-peer/issues/575).

Related Xenia work:
- #568 / PR #570 — single-workspace placement and resource-observation contract;
- #572 / PR #574 — bounded multi-workspace placement;
- #533 — Goal-Oriented Interaction Fidelity (GOIF);
- #527 — Version AoI and task-conditioned regions;
- #525 / #530 — deadline-aware freshness and fairness;
- #529 — preemptible sender scheduling units;
- #457 / #458 / #544 / #567 — physical input-to-photon, endpoint telemetry, matched interaction benchmarks and dual-clock assurance.

## 1. Why placement needs a quality contract

CPU, memory, accelerator count, and static capability labels are necessary but insufficient predictors of an interactive workspace. Two hosts with nominally identical resources can have different end-to-end behavior because of encoder/decoder support, GPU contention, client-to-host network path, jitter, queueing, codec profile, frame dependencies, audio playout, and recovery behavior.

A scheduler that only maximizes packing or minimizes estimated RTT may select a technically eligible machine that cannot satisfy the declared interactive task. Conversely, a candidate with lower raw throughput may provide better correct-feedback time and more stable interaction.

The proposed shift is:

**resource-fit scheduling → evidence-qualified, goal-conditioned service feasibility**

This is a bridge between the workspace placement work and GOIF; it is not a replacement for either the transport scheduler or effect-authority system.

## 2. Five separate objects

1. **Declared goal/profile.** A user or application explicitly selects a bounded workload class and declares quality requirements.
2. **Predicted capability.** A candidate has calibrated, source-bound observations for that profile and client/path class.
3. **Placement feasibility.** Hard security/resource constraints and qualified quality SLOs hold.
4. **Realized interaction outcome.** After a session runs, a synthetic application oracle and independent instruments measure what actually happened.
5. **Effect assurance.** The operation/effect evidence lifecycle remains separate. A verified permission, send ACK, transport receipt, or owner receipt is not a substitute for application-state success; a visible response is not a substitute for effect reconciliation.

Prediction must never be recorded as a realized outcome. A placement decision must not claim that a workflow succeeded.

## 3. WorkspaceQualityProfile

A profile is versioned and selected explicitly by the user/operator or declared through a documented, non-content application interface. Initial profile classes:

- **Editing / coding:** low-latency keyboard/pointer transitions, text/caret freshness and high text legibility.
- **General desktop administration:** accurate state transitions, predictable response and safe recovery.
- **High-motion interactive graphics:** input-to-photon latency, frame pacing, decode continuity and controlled visual quality.
- **Audio collaboration:** bounded playout delay, late-packet rate and underruns alongside interactive controls.
- **Remote GPU workstation:** GPU/VRAM/encoder/decoder capability plus measured client-to-host responsiveness.
- **Bulk transfer with active control:** durable file goodput while bounded control and audio latency remain protected.

A profile is a vector of requirements, not one scalar. Its dimensions can include:

- external input-to-photon p50/p95/p99/max;
- input-to-first-correct-feedback and time-to-correct-feedback;
- target-state success, wrong/missed/duplicate/reordered transitions;
- ordinary frame AoI, Version AoI, and worst declared critical-region version lag;
- audio playout delay, late packets and underruns;
- visual quality at matched bitrate and separate text/UI legibility;
- network RTT/jitter/loss and bandwidth envelope;
- CPU/GPU/RSS/energy cost and capacity headroom;
- reconnect/recovery and failure-domain limits.

Numeric thresholds must be tied to a profile version, workload, reference hardware, instrument, and network envelope. The #544 1080p60 wired-LAN hypotheses (I2P p50 ≤12 ms, p95 ≤20 ms, p99 ≤30 ms) are test hypotheses for that one declared test arm, not universal user-experience laws. 120 Hz, WAN, relay, remote GPU, and audio profiles require separately calibrated thresholds.

## 4. ResourcePerformanceObservation

Performance is usually a property of a host + client + path + codec + workload, not a property of a VM alone. A benchmark record used for placement should bind:

- provider and resource identity, resource generation, and inventory observation;
- client/host hardware class, GPU, encoder/decoder, driver and codec settings;
- Xenia/evaluator build SHA and configuration digest;
- exact quality-profile version, resolution, frame rate, visual-quality condition and workload ID;
- network path, direction, RTT, jitter, loss, bandwidth and relay/direct status;
- raw trace digest, sample count, calibration uncertainty and instrument identity;
- clock-domain and stage qualification;
- source identity, observation time, freshness limit and invalidation reason.

A local host benchmark cannot stand in for a client-to-host path measurement. A 1-way latency cannot be derived by subtracting monotonic clocks from different hosts. Photon measurements require an external actuator/trigger and photodiode or validated high-speed-camera setup; compositor callbacks and render-submit timestamps are not photons.

Missing, stale, contradictory, under-sampled, or uncalibrated evidence is INDETERMINATE, not a zero-latency measurement. A candidate can be feasible only for the profile and path envelope actually qualified.

## 5. Placement policy

### 5.1 Non-compensatory gates

Keep the existing hard gates first: tenant isolation, data residency, security domain, capacity, capability, health, and inventory freshness. Add profile-specific SLO feasibility only where the candidate has sufficient qualified evidence.

Cost, energy, utilization, affinity and resilience preferences cannot compensate for a hard security, residency, capacity, or declared SLO violation.

### 5.2 Evidence-aware decisions

Every candidate should be one of:

- ELIGIBLE: all mandatory facts are present, qualified, fresh and satisfy the hard constraints;
- REJECTED: fresh, trustworthy evidence establishes a hard constraint or SLO violation;
- INDETERMINATE: evidence is missing, stale, contradictory, under-sampled, uncalibrated, or uses incompatible clock domains.

The placement decision reports evidence coverage and reasons for every candidate. If some candidates are indeterminate but another candidate is eligible, the plan may be feasible among measured candidates, but it must say candidate-set coverage is incomplete. Do not claim global optimality across unknown candidates.

### 5.3 Pareto, not opaque QoE

Keep objective dimensions visible: correct-feedback latency, external I2P, freshness, audio quality, visual quality, resource fragmentation, energy/cost, network headroom, and failure-domain concentration. Hard gates come first; soft preferences can produce a Pareto frontier. Do not average incompatible dimensions into a QoE score or let an excellent average conceal a failed critical region.

### 5.4 No authorization or automatic migration

Quality profiles and placement observations do not grant authority. Reuse M1 consent, Mycelix delegation, effect-owner gates, revocation serialization and operation evidence. A plan is not a reservation; a reservation is not provider dispatch; provider dispatch is not readiness. Timeout after dispatch remains UNKNOWN until reconciled. Live migration/replanning is a separate future operation with its own authorization, idempotency, commit and recovery contract.

## 6. GOIF and evidence integration

The synthetic controlled application contract is:

TaskId → OperationId → AuthorizedInput → EffectOwnerResult → TargetStateVersion → ViewerFeedback → IndependentOracleReceipt

The test application exposes a declared non-content state marker and target version. It does not inspect real screens, typed text, window titles, clipboard data or passwords.

Measure distinct times:

- input generated;
- authorization/admission completed;
- host effect owner invoked;
- effect owner commit/reject/UNKNOWN;
- target application state transition;
- first correct viewer feedback;
- externally measured photon transition;
- evidence complete for A0/A1/A2/A3.

Keep the visible-response clock and evidence-completion clock separate. The signed assurance lag is descriptive, not a score; negative values must remain possible where independent clocks and timing bounds establish them. UNKNOWN age and reconciliation are separate outcomes.

A send ACK, transport receive, input injection function return, compositor callback, or recent frame must not be represented as proof of target-state success.

## 7. Preregistered evaluation

The machine-readable corpus is benchmarks/goal-conditioned-workspace-qoe-v0.1.json. It defines six declared profile classes, matched resource-only vs quality-aware decision pairs, and hostile measurement/evidence cases. It is preregistered and unmeasured; fixtures do not contain measured hardware results.

### 7.1 Policy comparators

1. **Resource-only:** current #570 single-workspace policy.
2. **Batch resource-only:** #574 bounded shared-capacity solver.
3. **SLO-filtered:** apply hard, evidence-qualified interaction constraints before ranking.
4. **Pareto goal-conditioned:** return non-dominated feasible plans across interaction, freshness, resource and cost dimensions.
5. **Offline oracle:** knows fixture outcomes and gives a bounded upper bound; simulation only, never a deployable policy.

Use identical canonical candidate snapshots, intent sets, profile, policy version and measurement evidence across comparators. Pin scheduler/product versions and all hardware/runtime data. K8s, Nomad and OpenStack do not natively promise Xenia's application-state or effect-evidence semantics; compare only the parts representable under matched constraints.

### 7.2 Metrics, always separate

**Safety and correctness**
- hard eligibility violations and capacity oversubscription;
- false-feasible and false-infeasible decisions;
- SLO admission against UNKNOWN/unqualified evidence;
- wrong/missed/duplicate/reordered controlled state transitions;
- false-finished feedback on rejected or UNKNOWN outcomes;
- evidence-coverage and INDETERMINATE reasons.

**Interaction quality**
- external I2P p50/p95/p99/max;
- time-to-first-correct-feedback and input-to-correct-feedback p50/p95/p99/max;
- GOIF target-state success and state-divergence duration;
- AoI/Version-AoI distributions and worst-critical-region lag;
- audio late/underrun rates and playout delay;
- visual quality and text/UI legibility at matched bitrate.

**Placement/cost**
- SLO-feasible rate and reasons for rejection/indeterminate;
- placement regret against bounded offline oracle;
- CPU/memory/GPU/VRAM utilization, fragmentation and stranded capacity;
- network headroom and failure-domain concentration;
- CPU/GPU/RSS/allocations/energy/bytes per correct task completion;
- plan stability/churn under inventory and path-observation changes.

Report p50/p95/p99/max, denominators, confidence intervals, per-profile strata and raw trace digests. Repeated runs of one fixture are not independent scenarios. Do not report only mean AoI or mean I2P.

## 8. Initial qualification gates

These are acceptance hypotheses, not measured results:

- zero false-feasible decisions in the held-out finite hostile corpus; one SLO admission against contradictory or UNKNOWN evidence invalidates the run;
- zero wrong/missed/duplicate/reordered transitions in the controlled application oracle;
- zero false-finished feedback when the effect outcome is rejected or UNKNOWN;
- meet each profile's calibrated I2P and correct-feedback SLO only on the exact declared hardware/network envelope;
- ≤5% matched-quality video-goodput loss versus the qualified non-goal-conditioned Xenia baseline, pending reproducibility;
- zero control/audio/bulk starvation under the separately qualified bounded-fairness policy;
- report false-infeasible rate and indeterminate coverage rather than hiding HOLDs in the success numerator.

A finite corpus is not a proof over all possible environments. Follow it with property tests, schedule exploration, fault injection and independent physical measurements.

## 9. Industry positioning

- Kubernetes' Scheduling Framework exposes plugin stages including Filter, Score, Reserve, Permit and Bind. Quality-aware filters/scorers can be implemented there, so Xenia's differentiator cannot simply be "we add a scheduler plugin."
- Nomad already does feasibility filtering, ranking, bin packing, affinity/anti-affinity and spread, with a plan queue for concurrent decisions.
- OpenStack Placement uses provider/consumer generations and rejects stale concurrent allocation attempts; re-read/re-evaluate is the right pattern for Xenia reservations.
- Borg is a production-scale reference for admission, packing, overcommit, sharing, isolation and recovery, not a direct prototype throughput comparator.
- Parsec, Sunshine/Moonlight and RDP belong to the user-visible remote-interaction comparison arms (#465/#544). Compare only the supported, matched paths with independent instrumentation. Do not mix vendor-reported figures with Xenia measurements.

The proposed contribution is a reproducible chain from declared task quality to evidence-qualified placement and later realized-outcome validation. It is not a new generic bin-packing algorithm and makes no SOTA superiority claim.

## 10. Delivery sequence

1. Freeze profile, measurement-evidence and clock qualification vocabulary.
2. Publish and independently adjudicate synthetic profiles/candidate traces and expected decisions.
3. Implement a deterministic offline evaluator and exact small-instance regret oracle.
4. Compare resource-only, SLO-filtered and Pareto policies on identical candidate snapshots.
5. Integrate only after #457/#458 and #533 contracts qualify the required source evidence.
6. Treat dynamic placement, migration and provider mutation as separate later work.

## 11. Privacy and non-claims

No screen-content understanding, OCR, LLM inference over user sessions, or sensitive application metadata is used. Profiles are explicit and bounded. Region/task weights cannot authorize effects or starve control/audio/bulk. No provider mutation, automatic migration, production readiness, certification, or performance/SOTA result is claimed.


### Current parity boundaries (documentation checked 18 December 2026)

Kubernetes is not merely a Filter/Score scheduler baseline anymore. Its documentation currently marks Gang Scheduling beta since v1.37 and Topology-Aware Workload Scheduling beta since v1.38. Gang scheduling supports all-or-nothing or minimum-count PodGroup placement; topology-aware scheduling can constrain a group to a topology domain. Xenia's all-or-nothing batch solver therefore is not novel relative to current Kubernetes capabilities. Compare it against the full relevant Workload/PodGroup and topology profile, not a legacy single-Pod placement loop.

Nomad's documented scheduler separates feasibility checking from ranking, primarily uses bin packing with affinity/anti-affinity, and submits an allocation plan to a plan queue. That queue resolves optimistic concurrency by accepting or rejecting plans and feeding conflicts back to the scheduler for re-planning. This is a mature baseline for Xenia's future plan/reservation conflict handling; Xenia's separate UNKNOWN state must still be reconciled against provider operation identity rather than confused with a rejected plan.

OpenStack Placement already protects concurrent allocation changes with resource-provider and consumer generations. A stale generation returns a conflict, after which the client should re-read, re-evaluate and retry with fresh state. Xenia should reuse this CAS/versioning discipline; novelty is not in generation checks themselves.

The GOIF research basis is also carefully bounded. The IEEE INFOCOM 2026 paper *Beyond Age of Information: Joint Optimization of Sampling, Processing, and Actuation Accuracy in Goal-Oriented Communication* studies a two-state Markov source over an unreliable wireless channel and shows that average AoI alone can be insufficient to characterize actuation error. It is a theoretical/networking motivation for Xenia's experiment—not evidence that a remote-desktop system achieves a particular QoE result. The Version-AoI line of work likewise motivates version/freshness metrics, but must be tested with Xenia's explicit non-content application markers and external instruments.

Matched references:
- Kubernetes Gang Scheduling (beta v1.37): https://kubernetes.io/docs/concepts/scheduling-eviction/gang-scheduling/
- Kubernetes Topology-Aware Workload Scheduling (beta v1.38): https://kubernetes.io/docs/concepts/scheduling-eviction/topology-aware-scheduling/
- Kubernetes Scheduling Framework: https://kubernetes.io/docs/concepts/scheduling-eviction/scheduling-framework/
- Nomad scheduler feasibility, ranking and plan queue: https://developer.hashicorp.com/nomad/docs/concepts/scheduling/how-scheduling-works
- Nomad affinity/spread and bin-packing: https://developer.hashicorp.com/nomad/docs/job-scheduling
- OpenStack resource-provider / consumer generations and concurrent update: https://docs.openstack.org/api-ref/placement/
- IEEE INFOCOM 2026 GOIF paper, DOI 10.1109/INFOCOM59046.2026.11571526: https://ieeexplore.ieee.org/abstract/document/11571526

These are capability and theory references, not matched performance results. Xenia must benchmark against pinned versions, identical candidate snapshots, equivalent objective/constraint sets, and the same external measurement boundary.

## 12. Executable test-only evidence oracle

The follow-on test branch adds the integration-test source at:

crates/xenia-workspace-model/tests/quality_evidence_contract.rs

It is standard-library-only and does not add production exports or runtime behavior.

It encodes a declared profile and a source-bound candidate observation. Before any measurement can qualify, the oracle checks exact profile binding to provider/resource identity, inventory generation, client/host class, codec, Xenia build, network path, resolution/frame rate, and quality condition. Each metric carries its own source identity, observation time, source-authentication fixture state, raw trace digest, instrument calibration ID, sample count and calibration uncertainty.

Each requested metric must occur exactly once, meet its minimum sample count, and use the metric-specific instrument and clock basis:
- input-to-photon: photodiode or calibrated high-speed camera, on an external common clock;
- correct feedback: synthetic application oracle, with a bounded synchronized-clock error;
- critical-region version lag: region-version oracle and logical version clock;
- audio underruns and control p99: endpoint-local oracle/trace and monotonic clock.

A measured hard-SLO breach on valid, matching evidence is REJECTED. Missing, duplicated, stale, future-dated, uncalibrated, under-sampled, or context-mismatched evidence is INDETERMINATE. Invalid context cannot be used to manufacture a false SLO rejection. The model does not cryptographically authenticate sources; source_authenticated is an explicit synthetic fixture seam.

**Current qualification boundary:** 30 Rust integration tests are authored, not compiled or executed in this environment. The benchmark manifest records the test source and coverage. This remains a decision oracle, not a production quality estimator, path-measurement agent, or scheduler.
