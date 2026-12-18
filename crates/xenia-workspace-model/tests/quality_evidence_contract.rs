//! Test-only oracle for profile-bound remote-interaction quality evidence.
//!
//! This is deliberately not a production placement API. It checks whether a
//! synthetic candidate observation is sufficiently bound, fresh, measured,
//! and instrument-qualified to be considered against a declared SLO profile.
//! It does not perform cryptographic signature verification.

use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Metric {
    InputToPhotonP95Us,
    CorrectFeedbackP95Ms,
    CriticalRegionVersionLag,
    AudioUnderrunPpm,
    ControlP99Ms,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Instrument {
    Photodiode,
    CalibratedHighSpeedCamera,
    SyntheticApplicationOracle,
    RegionVersionOracle,
    AudioPlaybackOracle,
    ControlTraceOracle,
    CompositorCallback,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClockBasis {
    ExternalCommonClock,
    BoundedSynchronized { error_bound_us: u64 },
    EndpointMonotonic,
    LogicalVersion,
    Unqualified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MetricRequirement {
    metric: Metric,
    maximum_value: u64,
    minimum_samples: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct QualityRequest {
    profile_id: String,
    profile_version: u32,
    provider_id: String,
    resource_id: String,
    inventory_generation: u64,
    client_class: String,
    host_class: String,
    codec_id: String,
    xenia_build_sha: String,
    network_path_id: String,
    resolution_width: u32,
    resolution_height: u32,
    frames_per_second: u32,
    quality_condition: String,
    now_ms: u64,
    maximum_observation_age_ms: u64,
    maximum_clock_error_us: u64,
    maximum_calibration_uncertainty_us: u64,
    requirements: Vec<MetricRequirement>,

}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MetricObservation {
    metric: Metric,
    value: u64,
    observed_at_ms: u64,
    source_id: String,
    source_authenticated: bool,
    raw_trace_digest: String,
    sample_count: u64,
    instrument_calibration_id: String,
    calibration_uncertainty_us: u64,
    instrument: Instrument,
    clock_basis: ClockBasis,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct QualityObservation {
    profile_id: String,
    profile_version: u32,
    provider_id: String,
    resource_id: String,
    inventory_generation: u64,
    client_class: String,
    host_class: String,
    codec_id: String,
    xenia_build_sha: String,
    network_path_id: String,
    resolution_width: u32,
    resolution_height: u32,
    frames_per_second: u32,
    quality_condition: String,
    measurements: Vec<MetricObservation>,

}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Disposition {
    Eligible,
    Rejected,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Reason {
    EmptyProfile,
    DuplicateRequirement,
    InvalidRequirementSampleCount,
    ProfileMismatch,
    ProviderMismatch,
    ResourceMismatch,
    InventoryGenerationMismatch,
    ClientClassMismatch,
    HostClassMismatch,
    CodecMismatch,
    BuildMismatch,
    NetworkPathMismatch,
    ResolutionMismatch,
    FrameRateMismatch,
    QualityConditionMismatch,
    FutureObservation,
    StaleObservation,
    UnauthenticatedSource,
    InvalidTraceDigest,
    MissingCalibration,
    CalibrationUncertaintyTooLarge,
    MissingMeasurementSource,
    MissingMetric,
    DuplicateMetric,
    UnexpectedMetric,
    InsufficientSamples,
    WrongInstrument,
    WrongClockBasis,
    ClockErrorTooLarge,
    HardSloViolation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CandidateVerdict {
    disposition: Disposition,
    reasons: Vec<Reason>,
}

fn instrument_and_clock_are_valid(
    metric: Metric,
    instrument: Instrument,
    clock_basis: ClockBasis,
    maximum_clock_error_us: u64,
) -> Result<(), Reason> {
    let valid = match metric {
        Metric::InputToPhotonP95Us => {
            let instrument_valid = matches!(
                instrument,
                Instrument::Photodiode | Instrument::CalibratedHighSpeedCamera
            );
            let clock_valid = clock_basis == ClockBasis::ExternalCommonClock;
            (instrument_valid, clock_valid)
        }
        Metric::CorrectFeedbackP95Ms => {
            let instrument_valid = instrument == Instrument::SyntheticApplicationOracle;
            let clock_valid = match clock_basis {
                ClockBasis::BoundedSynchronized { error_bound_us } => {
                    if error_bound_us > maximum_clock_error_us {
                        return Err(Reason::ClockErrorTooLarge);
                    }
                    true
                }
                _ => false,
            };
            (instrument_valid, clock_valid)
        }
        Metric::CriticalRegionVersionLag => (
            instrument == Instrument::RegionVersionOracle,
            clock_basis == ClockBasis::LogicalVersion,
        ),
        Metric::AudioUnderrunPpm => (
            instrument == Instrument::AudioPlaybackOracle,
            clock_basis == ClockBasis::EndpointMonotonic,
        ),
        Metric::ControlP99Ms => (
            instrument == Instrument::ControlTraceOracle,
            clock_basis == ClockBasis::EndpointMonotonic,
        ),
    };

    if !valid.0 {
        Err(Reason::WrongInstrument)
    } else if !valid.1 {
        Err(Reason::WrongClockBasis)
    } else {
        Ok(())
    }
}

fn valid_trace_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn evaluate(
    request: &QualityRequest,
    observation: &QualityObservation,
) -> CandidateVerdict {
    let mut reasons = BTreeSet::new();
    let mut hard_slo_violated = false;

    if request.requirements.is_empty() {
        reasons.insert(Reason::EmptyProfile);
    }
    let mut requested_metrics = BTreeSet::new();
    for requirement in &request.requirements {
        if requirement.minimum_samples == 0 {
            reasons.insert(Reason::InvalidRequirementSampleCount);
        }
        if !requested_metrics.insert(requirement.metric) {
            reasons.insert(Reason::DuplicateRequirement);
        }
    }

    if request.profile_id != observation.profile_id
        || request.profile_version != observation.profile_version
    {
        reasons.insert(Reason::ProfileMismatch);
    }
    if request.provider_id != observation.provider_id {
        reasons.insert(Reason::ProviderMismatch);
    }
    if request.resource_id != observation.resource_id {
        reasons.insert(Reason::ResourceMismatch);
    }
    if request.inventory_generation != observation.inventory_generation {
        reasons.insert(Reason::InventoryGenerationMismatch);
    }
    if request.client_class != observation.client_class {
        reasons.insert(Reason::ClientClassMismatch);
    }
    if request.host_class != observation.host_class {
        reasons.insert(Reason::HostClassMismatch);
    }
    if request.codec_id != observation.codec_id {
        reasons.insert(Reason::CodecMismatch);
    }
    if request.xenia_build_sha != observation.xenia_build_sha {
        reasons.insert(Reason::BuildMismatch);
    }
    if request.network_path_id != observation.network_path_id {
        reasons.insert(Reason::NetworkPathMismatch);
    }
    if request.resolution_width != observation.resolution_width
        || request.resolution_height != observation.resolution_height
    {
        reasons.insert(Reason::ResolutionMismatch);
    }
    if request.frames_per_second != observation.frames_per_second {
        reasons.insert(Reason::FrameRateMismatch);
    }
    if request.quality_condition != observation.quality_condition {
        reasons.insert(Reason::QualityConditionMismatch);
    }

    // Do not treat measurements for a different profile/path/build as a
    // reliable SLO rejection. They are unqualified evidence, not comparable
    // measurements of this request.
    let context_is_bound = reasons.is_empty();

    for requirement in &request.requirements {
        let matching: Vec<_> = observation
            .measurements
            .iter()
            .filter(|measurement| measurement.metric == requirement.metric)
            .collect();

        if matching.is_empty() {
            reasons.insert(Reason::MissingMetric);
            continue;
        }
        if matching.len() != 1 {
            reasons.insert(Reason::DuplicateMetric);
            continue;
        }

        let measurement = matching[0];
        if measurement.observed_at_ms > request.now_ms {
            reasons.insert(Reason::FutureObservation);
            continue;
        }
        if request.now_ms - measurement.observed_at_ms > request.maximum_observation_age_ms {
            reasons.insert(Reason::StaleObservation);
            continue;
        }
        if measurement.source_id.trim().is_empty() {
            reasons.insert(Reason::MissingMeasurementSource);
            continue;
        }
        if !measurement.source_authenticated {
            reasons.insert(Reason::UnauthenticatedSource);
            continue;
        }
        if !valid_trace_digest(&measurement.raw_trace_digest) {
            reasons.insert(Reason::InvalidTraceDigest);
            continue;
        }
        if measurement.instrument_calibration_id.trim().is_empty() {
            reasons.insert(Reason::MissingCalibration);
            continue;
        }
        if measurement.calibration_uncertainty_us > request.maximum_calibration_uncertainty_us {
            reasons.insert(Reason::CalibrationUncertaintyTooLarge);
            continue;
        }
        if measurement.sample_count < requirement.minimum_samples {
            reasons.insert(Reason::InsufficientSamples);
            continue;
        }
        if let Err(reason) = instrument_and_clock_are_valid(
            measurement.metric,
            measurement.instrument,
            measurement.clock_basis,
            request.maximum_clock_error_us,
        ) {
            reasons.insert(reason);
            continue;
        }

        if context_is_bound && measurement.value > requirement.maximum_value {
            hard_slo_violated = true;
        }
    }

    for measurement in &observation.measurements {
        if !request
            .requirements
            .iter()
            .any(|requirement| requirement.metric == measurement.metric)
        {
            reasons.insert(Reason::UnexpectedMetric);
        }
    }

    if hard_slo_violated {
        reasons.insert(Reason::HardSloViolation);
    }

    let disposition = if hard_slo_violated {
        Disposition::Rejected
    } else if reasons.is_empty() {
        Disposition::Eligible
    } else {
        Disposition::Indeterminate
    };

    CandidateVerdict {
        disposition,
        reasons: reasons.into_iter().collect(),
    }
}

fn request() -> QualityRequest {
    QualityRequest {
        profile_id: "editing-v1".into(),
        profile_version: 1,
        provider_id: "provider-a".into(),
        resource_id: "resource-01".into(),
        inventory_generation: 42,
        client_class: "client-gpu-a".into(),
        host_class: "host-gpu-b".into(),
        codec_id: "h264-main".into(),
        xenia_build_sha: "xenia-build-abc".into(),
        network_path_id: "path-client-a-host-b".into(),
        resolution_width: 1920,
        resolution_height: 1080,
        frames_per_second: 60,
        quality_condition: "ui-legibility-profile-v1".into(),
        now_ms: 50_000,
        maximum_observation_age_ms: 5_000,
        maximum_clock_error_us: 2_000,
        maximum_calibration_uncertainty_us: 1_000,
        requirements: vec![
            MetricRequirement {
                metric: Metric::InputToPhotonP95Us,
                maximum_value: 20_000,
                minimum_samples: 1_000,
            },
            MetricRequirement {
                metric: Metric::CorrectFeedbackP95Ms,
                maximum_value: 80,
                minimum_samples: 1_000,
            },
            MetricRequirement {
                metric: Metric::CriticalRegionVersionLag,
                maximum_value: 2,
                minimum_samples: 1_000,
            },
            MetricRequirement {
                metric: Metric::AudioUnderrunPpm,
                maximum_value: 100,
                minimum_samples: 1_000,
            },
            MetricRequirement {
                metric: Metric::ControlP99Ms,
                maximum_value: 75,
                minimum_samples: 1_000,
            },
        ],
    }
}


fn metric_observation(
    metric: Metric,
    value: u64,
    instrument: Instrument,
    clock_basis: ClockBasis,
) -> MetricObservation {
    MetricObservation {
        metric,
        value,
        observed_at_ms: 48_000,
        source_id: format!("source-{instrument:?}-v1"),
        source_authenticated: true,
        raw_trace_digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        sample_count: 1_500,
        instrument_calibration_id: format!("calibration-{instrument:?}-v1"),
        calibration_uncertainty_us: 200,
        instrument,
        clock_basis,
    }
}

fn observation() -> QualityObservation {
    QualityObservation {
        profile_id: "editing-v1".into(),
        profile_version: 1,
        provider_id: "provider-a".into(),
        resource_id: "resource-01".into(),
        inventory_generation: 42,
        client_class: "client-gpu-a".into(),
        host_class: "host-gpu-b".into(),
        codec_id: "h264-main".into(),
        xenia_build_sha: "xenia-build-abc".into(),
        network_path_id: "path-client-a-host-b".into(),
        resolution_width: 1920,
        resolution_height: 1080,
        frames_per_second: 60,
        quality_condition: "ui-legibility-profile-v1".into(),
        measurements: vec![
            metric_observation(
                Metric::InputToPhotonP95Us,
                18_000,
                Instrument::Photodiode,
                ClockBasis::ExternalCommonClock,
            ),
            metric_observation(
                Metric::CorrectFeedbackP95Ms,
                65,
                Instrument::SyntheticApplicationOracle,
                ClockBasis::BoundedSynchronized { error_bound_us: 500 },
            ),
            metric_observation(
                Metric::CriticalRegionVersionLag,
                1,
                Instrument::RegionVersionOracle,
                ClockBasis::LogicalVersion,
            ),
            metric_observation(
                Metric::AudioUnderrunPpm,
                20,
                Instrument::AudioPlaybackOracle,
                ClockBasis::EndpointMonotonic,
            ),
            metric_observation(
                Metric::ControlP99Ms,
                52,
                Instrument::ControlTraceOracle,
                ClockBasis::EndpointMonotonic,
            ),
        ],
    }
}

#[test]
fn fully_bound_fresh_qualified_candidate_is_eligible() {
    assert_eq!(
        evaluate(&request(), &observation()).disposition,
        Disposition::Eligible
    );
}

#[test]
fn hard_quality_limit_breach_is_rejected() {
    let mut evidence = observation();
    evidence.measurements[0].value = 20_001;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Rejected);
    assert!(verdict.reasons.contains(&Reason::HardSloViolation));
}

#[test]
fn profile_version_mismatch_is_indeterminate_not_a_qoe_result() {
    let mut evidence = observation();
    evidence.profile_version = 2;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::ProfileMismatch));
}

#[test]
fn client_path_mismatch_is_indeterminate() {
    let mut evidence = observation();
    evidence.network_path_id = "other-path".into();
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::NetworkPathMismatch));
    assert!(!verdict.reasons.contains(&Reason::HardSloViolation));
}

#[test]
fn host_codec_and_build_must_match_the_qualification_record() {
    for mutate in 0..3 {
        let mut evidence = observation();
        match mutate {
            0 => evidence.host_class = "other-host".into(),
            1 => evidence.codec_id = "different-codec".into(),
            _ => evidence.xenia_build_sha = "different-build".into(),
        }
        assert_eq!(
            evaluate(&request(), &evidence).disposition,
            Disposition::Indeterminate
        );
    }
}

#[test]
fn inventory_generation_mismatch_invalidates_quality_evidence() {
    let mut evidence = observation();
    evidence.inventory_generation += 1;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::InventoryGenerationMismatch));
}

#[test]
fn stale_and_future_observations_are_indeterminate() {
    let mut stale = observation();
    stale.measurements[0].observed_at_ms = 40_000;
    assert!(evaluate(&request(), &stale).reasons.contains(&Reason::StaleObservation));

    let mut future = observation();
    future.measurements[0].observed_at_ms = 50_001;
    assert!(evaluate(&request(), &future).reasons.contains(&Reason::FutureObservation));
}

#[test]
fn unauthenticated_source_or_invalid_trace_digest_is_not_eligible() {
    let mut evidence = observation();
    evidence.measurements[0].source_authenticated = false;
    evidence.measurements[0].raw_trace_digest.clear();
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::UnauthenticatedSource));
    assert!(verdict.reasons.contains(&Reason::InvalidTraceDigest));
}

#[test]
fn missing_metric_is_indeterminate_not_zero_latency() {
    let mut evidence = observation();
    evidence
        .measurements
        .retain(|measurement| measurement.metric != Metric::InputToPhotonP95Us);
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::MissingMetric));
}

#[test]
fn duplicate_metric_evidence_is_indeterminate() {
    let mut evidence = observation();
    evidence.measurements.push(evidence.measurements[0].clone());
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::DuplicateMetric));
}

#[test]
fn undersampled_tail_claim_is_indeterminate() {
    let mut evidence = observation();
    evidence.measurements[0].sample_count = 999;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::InsufficientSamples));
}

#[test]
fn compositor_callback_cannot_claim_input_to_photon() {
    let mut evidence = observation();
    evidence.measurements[0].instrument = Instrument::CompositorCallback;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::WrongInstrument));
}

#[test]
fn cross_host_photon_timing_requires_an_external_common_clock() {
    let mut evidence = observation();
    evidence.measurements[0].clock_basis = ClockBasis::EndpointMonotonic;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::WrongClockBasis));
}

#[test]
fn synchronized_feedback_clock_must_fit_the_declared_error_bound() {
    let mut evidence = observation();
    evidence.measurements[1].clock_basis = ClockBasis::BoundedSynchronized {
        error_bound_us: 2_001,
    };
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::ClockErrorTooLarge));
}

#[test]
fn wrong_application_oracle_cannot_establish_correct_feedback() {
    let mut evidence = observation();
    evidence.measurements[1].instrument = Instrument::ControlTraceOracle;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::WrongInstrument));
}

#[test]
fn missing_declared_region_version_oracle_is_indeterminate() {
    let mut evidence = observation();
    evidence.measurements[2].clock_basis = ClockBasis::EndpointMonotonic;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::WrongClockBasis));
}

#[test]
fn unexpected_metric_is_not_silently_accepted() {
    let mut req = request();
    req.requirements.retain(|requirement| requirement.metric != Metric::ControlP99Ms);
    let verdict = evaluate(&req, &observation());
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::UnexpectedMetric));
}

#[test]
fn one_proven_slo_breach_rejects_even_when_another_metric_is_missing() {
    let mut evidence = observation();
    evidence.measurements[0].value = 20_001;
    evidence
        .measurements
        .retain(|measurement| measurement.metric != Metric::AudioUnderrunPpm);
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Rejected);
    assert!(verdict.reasons.contains(&Reason::HardSloViolation));
    assert!(verdict.reasons.contains(&Reason::MissingMetric));
}

#[test]
fn input_order_does_not_change_verdict_or_reason_order() {
    let request = request();
    let forward = observation();
    let mut reverse = observation();
    reverse.measurements.reverse();
    assert_eq!(evaluate(&request, &forward), evaluate(&request, &reverse));
}

#[test]
fn measurement_context_mismatch_does_not_create_false_rejection() {
    let mut evidence = observation();
    evidence.network_path_id = "other-path".into();
    evidence.measurements[0].value = 999_999;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(!verdict.reasons.contains(&Reason::HardSloViolation));
}

#[test]
fn empty_quality_profile_is_indeterminate() {
    let mut req = request();
    req.requirements.clear();
    let verdict = evaluate(&req, &observation());
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::EmptyProfile));
}

#[test]
fn audio_and_control_require_endpoint_monotonic_measurements() {
    let mut evidence = observation();
    evidence.measurements[3].clock_basis = ClockBasis::Unqualified;
    evidence.measurements[4].clock_basis = ClockBasis::Unqualified;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert_eq!(
        verdict.reasons.iter().filter(|r| **r == Reason::WrongClockBasis).count(),
        2
    );
}
#[test]
fn missing_instrument_calibration_is_indeterminate() {
    let mut evidence = observation();
    evidence.measurements[0].instrument_calibration_id.clear();
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::MissingCalibration));
}

#[test]
fn calibration_uncertainty_must_fit_the_profile_bound() {
    let mut evidence = observation();
    evidence.measurements[0].calibration_uncertainty_us = 1_001;
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict
        .reasons
        .contains(&Reason::CalibrationUncertaintyTooLarge));
}

#[test]
fn calibrated_high_speed_camera_is_an_allowed_photon_instrument() {
    let mut evidence = observation();
    evidence.measurements[0].instrument = Instrument::CalibratedHighSpeedCamera;
    assert_eq!(
        evaluate(&request(), &evidence).disposition,
        Disposition::Eligible
    );
}

#[test]
fn profile_resolution_frame_rate_and_quality_condition_are_bound() {
    for mutation in 0..3 {
        let mut evidence = observation();
        match mutation {
            0 => evidence.resolution_width = 2560,
            1 => evidence.frames_per_second = 120,
            _ => evidence.quality_condition = "different-quality-target".into(),
        }
        assert_eq!(
            evaluate(&request(), &evidence).disposition,
            Disposition::Indeterminate
        );
    }
}

#[test]
fn provider_resource_and_client_identity_are_bound() {
    for mutation in 0..3 {
        let mut evidence = observation();
        match mutation {
            0 => evidence.provider_id = "provider-b".into(),
            1 => evidence.resource_id = "resource-02".into(),
            _ => evidence.client_class = "other-client".into(),
        }
        assert_eq!(
            evaluate(&request(), &evidence).disposition,
            Disposition::Indeterminate
        );
    }
}
#[test]
fn duplicate_profile_metric_requirements_fail_closed() {
    let mut req = request();
    req.requirements.push(req.requirements[0]);
    let verdict = evaluate(&req, &observation());
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::DuplicateRequirement));
}

#[test]
fn zero_sample_requirement_is_an_invalid_profile() {
    let mut req = request();
    req.requirements[0].minimum_samples = 0;
    let verdict = evaluate(&req, &observation());
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict
        .reasons
        .contains(&Reason::InvalidRequirementSampleCount));
}

#[test]
fn missing_measurement_source_identity_is_indeterminate() {
    let mut evidence = observation();
    evidence.measurements[0].source_id.clear();
    let verdict = evaluate(&request(), &evidence);
    assert_eq!(verdict.disposition, Disposition::Indeterminate);
    assert!(verdict.reasons.contains(&Reason::MissingMeasurementSource));
}

