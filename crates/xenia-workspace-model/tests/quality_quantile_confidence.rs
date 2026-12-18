//! Test-only distribution-free quantile confidence oracle.
//!
//! Uses order statistics and the Binomial(n, p) rank distribution. This is
//! statistical qualification of raw samples only; it does not authenticate
//! the instrument/source or establish that samples are independent.

const BASIS_POINTS: u16 = 10_000;
const MAX_SAMPLES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QuantileError {
    EmptySamples,
    InvalidQuantile,
    InvalidConfidence,
    TooManySamples,
    NoFiniteConfidenceInterval,
    NumericalFailure,
}

#[derive(Clone, Debug, PartialEq)]
struct QuantileConfidenceInterval {
    estimate: u64,
    lower: u64,
    upper: u64,
    estimate_rank: usize,
    lower_rank: usize,
    upper_rank: usize,
    sample_count: usize,
    quantile_basis_points: u16,
    requested_confidence_basis_points: u16,
    achieved_confidence: f64,
}

fn binomial_probabilities(n: usize, p: f64) -> Result<Vec<f64>, QuantileError> {
    if n == 0 || !p.is_finite() || !(0.0 < p && p < 1.0) {
        return Err(QuantileError::NumericalFailure);
    }

    let q = 1.0 - p;
    let mode = (((n as f64) + 1.0) * p).floor() as usize;
    let mode = mode.min(n);
    let r = mode.min(n - mode);

    // log(C(n, mode)) using the shorter side of the binomial coefficient.
    let mut log_choose = 0.0;
    for i in 1..=r {
        log_choose += ((n - r + i) as f64).ln() - (i as f64).ln();
    }
    let log_mode_probability =
        log_choose + (mode as f64) * p.ln() + ((n - mode) as f64) * q.ln();
    let mode_probability = log_mode_probability.exp();
    if !mode_probability.is_finite() || mode_probability <= 0.0 {
        return Err(QuantileError::NumericalFailure);
    }

    let mut probabilities = vec![0.0; n + 1];
    probabilities[mode] = mode_probability;

    // Recur down from the mode:
    // P(B=k-1)/P(B=k) = k/(n-k+1) * (1-p)/p.
    for k in (1..=mode).rev() {
        probabilities[k - 1] =
            probabilities[k] * (k as f64) / ((n - k + 1) as f64) * q / p;
    }

    // Recur up from the mode:
    // P(B=k+1)/P(B=k) = (n-k)/(k+1) * p/(1-p).
    for k in mode..n {
        probabilities[k + 1] =
            probabilities[k] * ((n - k) as f64) / ((k + 1) as f64) * p / q;
    }

    let total: f64 = probabilities.iter().sum();
    if !total.is_finite() || total <= 0.0 {
        return Err(QuantileError::NumericalFailure);
    }
    for probability in &mut probabilities {
        *probability /= total;
    }
    Ok(probabilities)
}

fn binomial_cumulative(probabilities: &[f64]) -> Vec<f64> {
    let mut cumulative = Vec::with_capacity(probabilities.len());
    let mut running = 0.0;
    for probability in probabilities {
        running += *probability;
        cumulative.push(running.min(1.0));
    }
    if let Some(last) = cumulative.last_mut() {
        *last = 1.0;
    }
    cumulative
}

fn empirical_nearest_rank(samples: &[u64], quantile_basis_points: u16) -> (usize, u64) {
    let numerator = (samples.len() as u128) * (quantile_basis_points as u128);
    let rank = ((numerator + (BASIS_POINTS as u128) - 1) / (BASIS_POINTS as u128)) as usize;
    let rank = rank.clamp(1, samples.len());
    (rank, samples[rank - 1])
}

fn exact_quantile_interval(
    raw_samples: &[u64],
    quantile_basis_points: u16,
    confidence_basis_points: u16,
) -> Result<QuantileConfidenceInterval, QuantileError> {
    if raw_samples.is_empty() {
        return Err(QuantileError::EmptySamples);
    }
    if quantile_basis_points == 0 || quantile_basis_points >= BASIS_POINTS {
        return Err(QuantileError::InvalidQuantile);
    }
    if confidence_basis_points == 0 || confidence_basis_points >= BASIS_POINTS {
        return Err(QuantileError::InvalidConfidence);
    }
    if raw_samples.len() > MAX_SAMPLES {
        return Err(QuantileError::TooManySamples);
    }

    let mut samples = raw_samples.to_vec();
    samples.sort_unstable();
    let n = samples.len();

    let (estimate_rank, estimate) =
        empirical_nearest_rank(&samples, quantile_basis_points);
    let p = (quantile_basis_points as f64) / (BASIS_POINTS as f64);
    let confidence = (confidence_basis_points as f64) / (BASIS_POINTS as f64);
    let alpha = 1.0 - confidence;
    let tail_probability = alpha / 2.0;

    let probabilities = binomial_probabilities(n, p)?;
    let cumulative = binomial_cumulative(&probabilities);

    // P(X_(k) <= q_p <= X_(l)) = P(k <= B <= l-1),
    // where B ~ Binomial(n, p). Keep each excluded tail <= alpha/2.
    let lower_rank = (1..=n)
        .filter(|rank| cumulative[rank - 1] <= tail_probability)
        .last();
    let upper_rank = (1..=n).find(|rank| cumulative[rank - 1] >= 1.0 - tail_probability);

    let (lower_rank, upper_rank) = match (lower_rank, upper_rank) {
        (Some(lower), Some(upper)) if lower < upper => (lower, upper),
        _ => {
            // At the minimum finite sample size, the only valid interval can
            // be the full sample range. It is accepted only if its exact
            // binomial coverage reaches the declared confidence.
            let full_range_coverage = cumulative[n - 1] - cumulative[0];
            if full_range_coverage + 1e-12 >= confidence {
                (1, n)
            } else {
                return Err(QuantileError::NoFiniteConfidenceInterval);
            }
        }
    };

    let achieved_confidence =
        cumulative[upper_rank - 1] - cumulative[lower_rank - 1];
    if achieved_confidence + 1e-12 < confidence {
        return Err(QuantileError::NumericalFailure);
    }

    Ok(QuantileConfidenceInterval {
        estimate,
        lower: samples[lower_rank - 1],
        upper: samples[upper_rank - 1],
        estimate_rank,
        lower_rank,
        upper_rank,
        sample_count: n,
        quantile_basis_points,
        requested_confidence_basis_points: confidence_basis_points,
        achieved_confidence,
    })
}

#[test]
fn p99_with_1000_samples_returns_order_statistic_interval() {
    let samples: Vec<u64> = (0..1_000).collect();
    let result = exact_quantile_interval(&samples, 9_900, 9_500).unwrap();
    assert_eq!(result.estimate_rank, 990);
    assert_eq!(result.estimate, 989);
    assert_eq!(result.lower_rank, 983);
    assert_eq!(result.upper_rank, 997);
    assert_eq!(result.lower, 982);
    assert_eq!(result.upper, 996);
    assert!(result.achieved_confidence >= 0.95);
    assert!((result.achieved_confidence - 0.976_094_763_5).abs() < 1e-8);
    assert_eq!(result.sample_count, 1_000);
}

#[test]
fn p99_at_minimum_finite_sample_count_uses_full_range() {
    let samples: Vec<u64> = (0..299).collect();
    let result = exact_quantile_interval(&samples, 9_900, 9_500).unwrap();
    assert_eq!(result.lower_rank, 1);
    assert_eq!(result.upper_rank, 299);
    assert_eq!(result.lower, 0);
    assert_eq!(result.upper, 298);
    assert!(result.achieved_confidence >= 0.95);
    assert!((result.achieved_confidence - 0.950_463_743_4).abs() < 1e-8);
}

#[test]
fn p99_below_minimum_finite_sample_count_is_indeterminate() {
    let samples: Vec<u64> = (0..298).collect();
    assert_eq!(
        exact_quantile_interval(&samples, 9_900, 9_500),
        Err(QuantileError::NoFiniteConfidenceInterval)
    );
}

#[test]
fn p95_at_minimum_finite_sample_count_is_supported() {
    let samples: Vec<u64> = (0..59).collect();
    let result = exact_quantile_interval(&samples, 9_500, 9_500).unwrap();
    assert_eq!(result.lower_rank, 1);
    assert_eq!(result.upper_rank, 59);
    assert!(result.achieved_confidence >= 0.95);
    assert!((result.achieved_confidence - 0.951_505_474_8).abs() < 1e-8);
}

#[test]
fn nearest_rank_quantile_convention_is_explicit() {
    let samples: Vec<u64> = (1..=10).collect();
    let result = exact_quantile_interval(&samples, 5_000, 9_500).unwrap();
    assert_eq!(result.estimate_rank, 5);
    assert_eq!(result.estimate, 5);
}

#[test]
fn input_order_does_not_change_interval() {
    let mut samples: Vec<u64> = (0..1_000).map(|n| (n * 37) % 1_000).collect();
    let first = exact_quantile_interval(&samples, 9_900, 9_500).unwrap();
    samples.reverse();
    let second = exact_quantile_interval(&samples, 9_900, 9_500).unwrap();
    assert_eq!(first, second);
}

#[test]
fn caller_sample_buffer_is_not_mutated() {
    let samples: Vec<u64> = vec![9, 1, 7, 3, 5, 2, 8, 4, 6, 10];
    let original = samples.clone();
    let _ = exact_quantile_interval(&samples, 5_000, 9_500).unwrap();
    assert_eq!(samples, original);
}

#[test]
fn ties_and_constant_measurements_are_handled_deterministically() {
    let samples = vec![42; 1_000];
    let result = exact_quantile_interval(&samples, 9_900, 9_500).unwrap();
    assert_eq!(result.estimate, 42);
    assert_eq!(result.lower, 42);
    assert_eq!(result.upper, 42);
    assert!(result.achieved_confidence >= 0.95);
}

#[test]
fn empty_samples_are_rejected() {
    assert_eq!(
        exact_quantile_interval(&[], 9_900, 9_500),
        Err(QuantileError::EmptySamples)
    );
}

#[test]
fn invalid_quantile_boundaries_are_rejected() {
    let samples = vec![1, 2, 3, 4, 5, 6];
    assert_eq!(
        exact_quantile_interval(&samples, 0, 9_500),
        Err(QuantileError::InvalidQuantile)
    );
    assert_eq!(
        exact_quantile_interval(&samples, 10_000, 9_500),
        Err(QuantileError::InvalidQuantile)
    );
}

#[test]
fn invalid_confidence_boundaries_are_rejected() {
    let samples = vec![1, 2, 3, 4, 5, 6];
    assert_eq!(
        exact_quantile_interval(&samples, 9_900, 0),
        Err(QuantileError::InvalidConfidence)
    );
    assert_eq!(
        exact_quantile_interval(&samples, 9_900, 10_000),
        Err(QuantileError::InvalidConfidence)
    );
}

#[test]
fn p99_at_99_percent_confidence_requires_more_than_the_95_percent_minimum() {
    let samples: Vec<u64> = (0..459).collect();
    let result = exact_quantile_interval(&samples, 9_900, 9_900).unwrap();
    assert!(result.achieved_confidence >= 0.99);
    assert!((result.achieved_confidence - 0.990_079_025_8).abs() < 1e-8);
}

#[test]
fn isolated_maximum_does_not_masquerade_as_the_p99_point_estimate() {
    let mut samples: Vec<u64> = (0..1_000).map(|n| n as u64).collect();
    samples[999] = 1_000_000;
    let result = exact_quantile_interval(&samples, 9_900, 9_500).unwrap();
    assert_eq!(result.estimate, 989);
    assert_eq!(result.upper, 996);
    assert!(result.achieved_confidence >= 0.95);
}
