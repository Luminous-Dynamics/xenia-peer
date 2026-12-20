# Ambiguity debt and evidence-complete throughput v0.1

**Status:** benchmark protocol extension; preregistered and unmeasured.  
**Related:** #561, #562; benchmark `journal-head-anchor-v0.1.json`.

## Why raw throughput is the wrong objective

A remote-control system can report high packet or operation throughput while leaving an unknown fraction of protected effects unresolved. A system that retries ambiguous writes may appear faster while creating duplicate effects. A system that silently terminalizes UNKNOWN may improve its dashboard while destroying the evidence contract.

Xenia therefore measures both safety and the cost of preserving safety. The primary productivity metric is **evidence-complete throughput (TQOT)**, not raw transport throughput.

## Metric definitions

### Evidence-complete throughput (TQOT)

For a fixed assurance tier and a preregistered cohort:

`TQOT_t = N_t^{evidence complete} / elapsed wall time`

The numerator counts only operations that reach the terminal outcome required by the policy for tier `t`, with all required owner and independent-observation/checkpoint evidence present. The cohort denominator is all operations durably admitted during the measurement window. Report unresolved/censored operations separately; do not exclude them from the cohort or call them successes.

Always report raw transport throughput as a separate diagnostic, never as a substitute for TQOT.

### Ambiguity debt

For each operation `i`, measure elapsed time from the first durable UNKNOWN observation until independently verified reconciliation. If it remains UNKNOWN at the measurement cutoff, measure through the cutoff and mark it unresolved/censored.

`D = sum_i (w_i * unknown_age_i_seconds)`

`w_i` is a policy-bound risk weight fixed in a versioned manifest before the run, derived from assurance tier and resource class. Publish both weighted debt and unweighted age distributions. Do not tune weights after seeing outcomes.

This is an operational exposure metric, not a claim that different risks are morally or physically interchangeable. Keep the underlying per-tier and per-resource distributions visible.

### Required companion measures

- UNKNOWN fraction and unresolved count at cutoff.
- UNKNOWN age p50/p95/p99/p999 and risk-weighted ambiguity debt per 1,000 admissions.
- Independently verified reconciliation latency p50/p95/p99/p999.
- Admission-to-evidence-complete latency p50/p95/p99/p999.
- Evidence-complete TQOT per assurance tier.
- False terminalization, false success and duplicate owner-effect counts.
- Evidence bytes and CPU per evidence-complete outcome.
- Witness CAS and live-witness revalidation latency, separately from local WAL fsync.

## Anti-gaming constraints

1. UNKNOWN cannot be closed by timeout, process restart, transport success or operator convenience.
2. An owner error is not proof of NotCommitted unless the owner supplies evidence that rules out commit.
3. Reconciliation must bind the exact canonical OperationId and operation-context digest.
4. The risk-weight manifest is immutable during a run; publish its version and hash.
5. Every cohort member remains in the denominator. Report censoring and unresolved operations explicitly.
6. Never optimize ambiguity debt by retrying UNKNOWN or weakening assurance tiers.
7. Report zero-tolerance correctness counts beside all performance numbers.

## Matched comparison protocol

Compare A2 local-WAL and A3 witness-anchored execution on the same hardware, owner API, operation mix, payload sizes, concurrency levels, network region, filesystem, kernel, Rust toolchain and fault schedule. Use the same canonical operation identities and deterministic replay corpus. The only intended treatment variable is the additional independent witness contract and its required revalidation.

Measure concurrency 1/8/32/128, preserve raw samples, and publish p50/p95/p99/p999 with confidence intervals. Separate warm and cold witness paths, CAS conflicts, witness unavailability and post-CAS crash windows. Include a same-disk checkpoint as a negative control, never as an independent witness.

Do not publish an A3 latency target until a real independently administered witness backend and its durability/availability contract are selected and measured. The in-memory witness is only a correctness test double.

## Zero-tolerance safety gates

- zero owner invocations without the exact Attempted event in an independently accepted witness prefix;
- zero duplicate owner invocations per canonical OperationId;
- zero automatic retries of UNKNOWN;
- zero false terminalization or false success;
- zero accepted WAL rollback/fork;
- zero effect commits when revocation wins the owner's local commit linearization point.

A run that violates any gate is not a successful performance result, even if TQOT or raw throughput is high.

## Industry positioning

Kafka's exactly-once semantics are scoped to its transactional producer/consumer and cooperating destination systems. Temporal explicitly expects retryable activities to be idempotent because a worker may complete an activity and fail before reporting completion. Those are useful engineering baselines, not direct competitors for an independently witnessed remote-effect contract.

Xenia's proposed distinction is the combination of:
- a stable operation identity across admission, owner, receipt, reconciliation and export;
- an explicit UNKNOWN state with no automatic retry;
- independently anchored Attempted evidence for A3 before owner invocation;
- owner-side revocation fencing at the actual commit point;
- measured evidence-complete outcomes and ambiguity debt.

This is a research hypothesis, not a SOTA claim. It becomes a defensible advantage only after production witness/owner adapters, exact-head qualification and independently reproducible matched benchmarks exist.

## Claim boundary

This protocol defines metrics and acceptance semantics. It does not implement a remote witness, prove owner truth, establish real filesystem durability, or report measured performance. The benchmark manifest remains `preregistered_unmeasured`.
