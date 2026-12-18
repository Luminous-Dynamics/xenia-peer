# Goal-Conditioned Quantile Confidence v0.1

Status: test-only statistical reference model and preregistered fixture manifest. Not a production estimator and not yet compiled or executed.

Tracking: [#584 — raw-sample quantile confidence](https://github.com/Luminous-Dynamics/xenia-peer/issues/584).

Related: [#575](https://github.com/Luminous-Dynamics/xenia-peer/issues/575), [PR #581](https://github.com/Luminous-Dynamics/xenia-peer/pull/581), [PR #583](https://github.com/Luminous-Dynamics/xenia-peer/pull/583).

## 1. Problem

A measurement pipeline must not accept a caller-supplied p95/p99 scalar as proof that a tail SLO is supported. A percentile point estimate is sensitive to sample count, tail behavior, and whether the observations are independent and identically distributed.

The #583 quality-evidence oracle binds each metric to its own source, time, trace digest, instrument calibration, uncertainty, sample count, and clock basis. It still receives a supplied measurement value; it does not compute tail quantiles. This test-only model adds raw-sample percentile and distribution-free confidence-interval calculations.

## 2. Distribution-free order-statistic interval

For independent observations from a continuous distribution, let q_p=F^-1(p) be the population quantile. The count B of observations below q_p follows Binomial(n,p). The interval using the k-th and l-th order statistics has coverage:

P(X_(k) <= q_p <= X_(l)) = P(k <= B <= l-1)

= sum_{j=k}^{l-1} C(n,j) p^j (1-p)^(n-j).

The chosen rank interval keeps each excluded tail at or below alpha/2, where alpha=1-confidence. Achieved confidence is computed and returned; due to the discrete binomial distribution it can exceed the requested level.

If equal-tail finite ranks do not exist, the model tries the full observed sample range. It accepts that interval only if its binomial coverage reaches the requested confidence. Otherwise the result is NoFiniteConfidenceInterval, which must map to INDETERMINATE rather than a guessed percentile.

### Empirical point estimate

The point estimate is explicitly fixed to the nearest-rank convention:

rank = ceil(p * n)

The sorted observation at that one-based rank is the empirical percentile. Other interpolation conventions may be benchmarked separately, but they must never be mixed in one comparison.

## 3. Numerical implementation

The Rust integration-test oracle is crates/xenia-workspace-model/tests/quality_quantile_confidence.rs.

- Standard-library-only; no production API or dependencies.
- Raw samples are cloned and sorted; the caller's buffer is not mutated.
- Binomial probabilities are evaluated by a mode-centered probability recurrence to avoid calculating tiny tail probabilities from a zero-probability starting point.
- The recurrence uses f64 and normalizes the probability vector. It does not use a normal approximation for the quantile interval.
- The maximum fixture size is bounded at 1,000,000 samples to bound test-model memory.
- The achieved coverage, ranks, sample count and empirical estimate are returned.
- This is a numerically evaluated exact order-statistic method, not arbitrary-precision arithmetic. Floating-point precision and underflow bounds require further validation before using it as a production statistical library.

The method assumes independent, same-distribution samples within one metric stratum. It does not detect correlated samples, thermal drift, network regime changes, instrumentation faults, selection bias, dropped samples, or improper pooling. Those require source/protocol controls in the measurement collector and separate scenario/run accounting.

## 4. Fixed reference fixtures

The independent binomial reference fixtures recorded by this test suite include:

| Quantile | n | Confidence | Expected ranks | Achieved confidence |
|---|---:|---:|---:|---:|
| p99 | 1,000 | 95% | 983–997 | 97.60947635% |
| p99 | 299 | 95% | 1–299 | 95.04637434% |
| p99 | 298 | 95% | no finite interval | 94.99633771% full-range coverage |
| p95 | 59 | 95% | 1–59 | 95.15054748% |
| p99 | 459 | 99% | 1–459 | 99.00790258% |

These are rank/coverage fixtures, not Xenia measurements. At the minimum sample count the confidence interval may be extremely wide; meeting a minimum count does not imply a useful or narrow interval.

The 2026 paper *Beyond Point Estimates: Distributional Uncertainty in Machine Learning Performance Evaluation* describes exact distribution-free quantile confidence intervals based on order statistics and the binomial distribution. It gives minimum sample counts including p99 at 95% confidence (299) and p99 at 99% confidence (459). See: https://www.sciencedirect.com/science/article/pii/S2666827026001982/pdf#page=5.

## 5. Test coverage

13 authored integration tests cover:

- p99 1,000-sample exact ranks/coverage;
- p99 finite interval threshold at 299 and rejection at 298;
- p95 threshold at 59;
- p99 at 99% confidence and n=459;
- nearest-rank empirical point estimate;
- input-order invariance and caller-buffer immutability;
- ties/constant samples;
- empty data and invalid quantile/confidence boundaries;
- isolated maximum outlier not masquerading as the p99 point estimate.

No test result is claimed until exact-head CI compiles and runs the test source.

## 6. Benchmark protocol

The machine-readable corpus is benchmarks/goal-conditioned-quantile-confidence-v0.1.json. It remains preregistered_unmeasured.

Performance work should report p50/p95/p99 runtime, allocations, RSS and peak memory at 1k/10k/100k raw samples, separately from instrument acquisition and trace I/O. Report all quantile and confidence levels with source-stratified sample denominators and achieved coverage. Do not collapse profiles, hardware, path, codec, instruments or calibration epochs into one population.

## 7. Claim boundary

This reference model does not authenticate source signatures, certify an instrument, prove independence, compute uncertainty for time-varying/non-stationary populations, detect dropped samples, or provide production-grade numerical guarantees. A passing test only establishes that the implementation matches its finite reference fixtures. It does not prove measured QoE, scheduler quality, availability, production readiness, or SOTA superiority.
