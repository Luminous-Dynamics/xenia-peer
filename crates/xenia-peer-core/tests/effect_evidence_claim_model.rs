// Copyright (c) 2026 Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Test-only semantic oracle for Xenia effect-evidence claims.
//!
//! This deliberately does not implement signatures, canonical wire encoding,
//! key custody, WAL verification, or a dispatch capability. The signature
//! boolean is a hostile-fixture seam, not cryptographic verification.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AssuranceTier {
    A0,
    A1,
    A2,
    A3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ClaimType {
    AuthorizationAdmitted,
    AttemptDurablyRecorded,
    AttemptIndependentlyAnchored,
    OwnerCommitted,
    OwnerNotCommitted,
    OwnerOutcomeUnknown,
    LocalTransportAccepted,
    PeerReceived,
    ApplicationObserved,
    HumanPerceived,
    JournalPrefixAnchored,
    ReconciledCommitted,
    ReconciledNotCommitted,
    ReconciledObserved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IssuerRole {
    PolicyEngine,
    WalVerifier,
    JournalWitness,
    EffectOwner,
    LocalTransport,
    Peer,
    ApplicationObserver,
    HumanObserver,
    Reconciler,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Subject {
    operation_id: u128,
    context_digest: [u8; 32],
    policy_digest: [u8; 32],
    authority_epoch: u64,
    assurance_tier: AssuranceTier,
    lane: u16,
    direction: u8,
    resource_digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Claim {
    claim_id: u64,
    claim_type: ClaimType,
    subject: Subject,
    issuer_id: u64,
    issuer_key_epoch: u64,
    issuer_role: IssuerRole,
    rule_set_version: u16,
    attempt_generation: u64,
    issued_at_wallclock_secs: u64,
    expires_at_wallclock_secs: u64,
    signature_valid: bool,
    parent_claim_ids: Vec<u64>,
}

#[derive(Clone, Debug)]
struct VerifierPolicy {
    now_wallclock_secs: u64,
    max_age_secs: u64,
    max_claims: usize,
    max_graph_depth: usize,
    max_parents_per_claim: usize,
    max_total_parent_edges: usize,
    expected_rule_set_version: u16,
    revoked_issuer_keys: BTreeSet<(u64, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerifyError {
    EmptyEvidenceSet,
    TooManyClaims,
    DuplicateClaimId,
    DuplicateParent,
    ProvenanceFanoutTooLarge,
    ParentEdgeBudgetExceeded,
    SignatureInvalid,
    SubjectMismatch,
    UnauthorizedIssuerRole,
    RevokedIssuerKey,
    RuleSetMismatch,
    FutureIssuedAt,
    ExpiredClaim,
    StaleClaim,
    MissingParent,
    ProvenanceCycle,
    ProvenanceTooDeep,
    ConflictingOwnerOutcomes,
}

#[derive(Clone, Debug)]
struct VerifiedEvidenceSet {
    subject: Subject,
    exact_claim_types: BTreeSet<ClaimType>,
    claim_count: usize,
}

impl VerifiedEvidenceSet {
    fn has_exact_claim(&self, claim_type: ClaimType) -> bool {
        self.exact_claim_types.contains(&claim_type)
    }

    fn claim_count(&self) -> usize {
        self.claim_count
    }

    fn subject(&self) -> &Subject {
        &self.subject
    }
}

fn authorized_role(claim_type: ClaimType, role: IssuerRole) -> bool {
    match claim_type {
        ClaimType::AuthorizationAdmitted => role == IssuerRole::PolicyEngine,
        ClaimType::AttemptDurablyRecorded => role == IssuerRole::WalVerifier,
        ClaimType::AttemptIndependentlyAnchored | ClaimType::JournalPrefixAnchored => {
            role == IssuerRole::JournalWitness
        }
        ClaimType::OwnerCommitted
        | ClaimType::OwnerNotCommitted
        | ClaimType::OwnerOutcomeUnknown => role == IssuerRole::EffectOwner,
        ClaimType::LocalTransportAccepted => role == IssuerRole::LocalTransport,
        ClaimType::PeerReceived => role == IssuerRole::Peer,
        ClaimType::ApplicationObserved => role == IssuerRole::ApplicationObserver,
        ClaimType::HumanPerceived => role == IssuerRole::HumanObserver,
        ClaimType::ReconciledCommitted
        | ClaimType::ReconciledNotCommitted
        | ClaimType::ReconciledObserved => role == IssuerRole::Reconciler,
    }
}

fn verify_claim_set(
    expected_subject: &Subject,
    claims: &[Claim],
    policy: &VerifierPolicy,
) -> Result<VerifiedEvidenceSet, VerifyError> {
    if claims.is_empty() {
        return Err(VerifyError::EmptyEvidenceSet);
    }
    if claims.len() > policy.max_claims {
        return Err(VerifyError::TooManyClaims);
    }

    let mut by_id = BTreeMap::new();
    let mut exact_claim_types = BTreeSet::new();
    let mut committed_generations = BTreeSet::new();
    let mut not_committed_generations = BTreeSet::new();
    let mut total_parent_edges = 0usize;

    for (index, claim) in claims.iter().enumerate() {
        if by_id.insert(claim.claim_id, index).is_some() {
            return Err(VerifyError::DuplicateClaimId);
        }
        if claim.subject != *expected_subject {
            return Err(VerifyError::SubjectMismatch);
        }
        if !claim.signature_valid {
            return Err(VerifyError::SignatureInvalid);
        }
        if !authorized_role(claim.claim_type, claim.issuer_role) {
            return Err(VerifyError::UnauthorizedIssuerRole);
        }
        if policy
            .revoked_issuer_keys
            .contains(&(claim.issuer_id, claim.issuer_key_epoch))
        {
            return Err(VerifyError::RevokedIssuerKey);
        }
        if claim.rule_set_version != policy.expected_rule_set_version {
            return Err(VerifyError::RuleSetMismatch);
        }
        if claim.issued_at_wallclock_secs > policy.now_wallclock_secs {
            return Err(VerifyError::FutureIssuedAt);
        }
        if claim.expires_at_wallclock_secs <= policy.now_wallclock_secs {
            return Err(VerifyError::ExpiredClaim);
        }
        if policy.now_wallclock_secs - claim.issued_at_wallclock_secs > policy.max_age_secs {
            return Err(VerifyError::StaleClaim);
        }

        if claim.parent_claim_ids.len() > policy.max_parents_per_claim {
            return Err(VerifyError::ProvenanceFanoutTooLarge);
        }
        total_parent_edges = total_parent_edges
            .checked_add(claim.parent_claim_ids.len())
            .ok_or(VerifyError::ParentEdgeBudgetExceeded)?;
        if total_parent_edges > policy.max_total_parent_edges {
            return Err(VerifyError::ParentEdgeBudgetExceeded);
        }

        let mut unique_parents = BTreeSet::new();
        for parent_id in &claim.parent_claim_ids {
            if !unique_parents.insert(*parent_id) {
                return Err(VerifyError::DuplicateParent);
            }
        }

        match claim.claim_type {
            ClaimType::OwnerCommitted => {
                committed_generations.insert(claim.attempt_generation);
            }
            ClaimType::OwnerNotCommitted => {
                not_committed_generations.insert(claim.attempt_generation);
            }
            _ => {}
        }

        exact_claim_types.insert(claim.claim_type);
    }

    if committed_generations
        .iter()
        .any(|generation| not_committed_generations.contains(generation))
    {
        return Err(VerifyError::ConflictingOwnerOutcomes);
    }

    let mut colors = BTreeMap::new();
    for claim in claims {
        visit_provenance(
            claim.claim_id,
            claims,
            &by_id,
            &mut colors,
            1,
            policy.max_graph_depth,
        )?;
    }

    Ok(VerifiedEvidenceSet {
        subject: expected_subject.clone(),
        exact_claim_types,
        claim_count: claims.len(),
    })
}

fn visit_provenance(
    claim_id: u64,
    claims: &[Claim],
    by_id: &BTreeMap<u64, usize>,
    colors: &mut BTreeMap<u64, u8>,
    depth: usize,
    max_depth: usize,
) -> Result<(), VerifyError> {
    if depth > max_depth {
        return Err(VerifyError::ProvenanceTooDeep);
    }

    match colors.get(&claim_id) {
        Some(&1) => return Err(VerifyError::ProvenanceCycle),
        Some(&2) => return Ok(()),
        _ => {}
    }

    let index = *by_id.get(&claim_id).ok_or(VerifyError::MissingParent)?;
    colors.insert(claim_id, 1);

    for parent_id in &claims[index].parent_claim_ids {
        if !by_id.contains_key(parent_id) {
            return Err(VerifyError::MissingParent);
        }
        visit_provenance(
            *parent_id,
            claims,
            by_id,
            colors,
            depth + 1,
            max_depth,
        )?;
    }

    colors.insert(claim_id, 2);
    Ok(())
}

fn test_subject() -> Subject {
    Subject {
        operation_id: 0x5845_4e49_4100_0000_0000_0000_0000_0001,
        context_digest: [0xA1; 32],
        policy_digest: [0xB2; 32],
        authority_epoch: 7,
        assurance_tier: AssuranceTier::A2,
        lane: 2,
        direction: 1,
        resource_digest: [0xC3; 32],
    }
}

fn test_policy() -> VerifierPolicy {
    VerifierPolicy {
        now_wallclock_secs: 100,
        max_age_secs: 50,
        max_claims: 32,
        max_graph_depth: 8,
        max_parents_per_claim: 8,
        max_total_parent_edges: 64,
        expected_rule_set_version: 1,
        revoked_issuer_keys: BTreeSet::new(),
    }
}

fn test_claim(
    claim_id: u64,
    claim_type: ClaimType,
    issuer_role: IssuerRole,
) -> Claim {
    Claim {
        claim_id,
        claim_type,
        subject: test_subject(),
        issuer_id: 42,
        issuer_key_epoch: 3,
        issuer_role,
        rule_set_version: 1,
        attempt_generation: 1,
        issued_at_wallclock_secs: 90,
        expires_at_wallclock_secs: 200,
        signature_valid: true,
        parent_claim_ids: Vec::new(),
    }
}

#[test]
fn accepts_exact_subject_and_authorized_owner_claim() {
    let subject = test_subject();
    let claims = [test_claim(
        1,
        ClaimType::OwnerCommitted,
        IssuerRole::EffectOwner,
    )];

    let verified = verify_claim_set(&subject, &claims, &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::OwnerCommitted));
    assert!(!verified.has_exact_claim(ClaimType::PeerReceived));
    assert_eq!(verified.claim_count(), 1);
    assert_eq!(verified.subject(), &subject);
}

#[test]
fn local_transport_acceptance_does_not_entail_peer_receipt() {
    let claims = [test_claim(
        1,
        ClaimType::LocalTransportAccepted,
        IssuerRole::LocalTransport,
    )];
    let verified = verify_claim_set(&test_subject(), &claims, &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::LocalTransportAccepted));
    assert!(!verified.has_exact_claim(ClaimType::PeerReceived));
    assert!(!verified.has_exact_claim(ClaimType::ApplicationObserved));
}

#[test]
fn peer_receipt_does_not_entail_application_observation() {
    let claims = [test_claim(1, ClaimType::PeerReceived, IssuerRole::Peer)];
    let verified = verify_claim_set(&test_subject(), &claims, &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::PeerReceived));
    assert!(!verified.has_exact_claim(ClaimType::ApplicationObserved));
    assert!(!verified.has_exact_claim(ClaimType::HumanPerceived));
}

#[test]
fn application_observation_does_not_entail_human_perception() {
    let claims = [test_claim(
        1,
        ClaimType::ApplicationObserved,
        IssuerRole::ApplicationObserver,
    )];
    let verified = verify_claim_set(&test_subject(), &claims, &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::ApplicationObserved));
    assert!(!verified.has_exact_claim(ClaimType::HumanPerceived));
}

#[test]
fn journal_prefix_anchor_does_not_entail_owner_commit() {
    let claims = [test_claim(
        1,
        ClaimType::JournalPrefixAnchored,
        IssuerRole::JournalWitness,
    )];
    let verified = verify_claim_set(&test_subject(), &claims, &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::JournalPrefixAnchored));
    assert!(!verified.has_exact_claim(ClaimType::OwnerCommitted));
}

#[test]
fn attempted_anchor_does_not_entail_owner_invocation_or_commit() {
    let claims = [test_claim(
        1,
        ClaimType::AttemptIndependentlyAnchored,
        IssuerRole::JournalWitness,
    )];
    let verified = verify_claim_set(&test_subject(), &claims, &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::AttemptIndependentlyAnchored));
    assert!(!verified.has_exact_claim(ClaimType::OwnerCommitted));
    assert!(!verified.has_exact_claim(ClaimType::OwnerNotCommitted));
}

#[test]
fn rejects_a_claim_signed_by_an_unauthorized_role() {
    let claims = [test_claim(
        1,
        ClaimType::OwnerCommitted,
        IssuerRole::JournalWitness,
    )];

    assert_eq!(
        verify_claim_set(&test_subject(), &claims, &test_policy()).err(),
        Some(VerifyError::UnauthorizedIssuerRole)
    );
}

#[test]
fn assurance_tier_and_every_subject_scope_field_are_bound_exactly() {
    for tier in [
        AssuranceTier::A0,
        AssuranceTier::A1,
        AssuranceTier::A2,
        AssuranceTier::A3,
    ] {
        let mut expected_subject = test_subject();
        expected_subject.assurance_tier = tier;
        let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
        claim.subject = expected_subject.clone();

        let verified = verify_claim_set(&expected_subject, &[claim], &test_policy()).unwrap();
        assert_eq!(verified.subject().assurance_tier, tier);
    }

    let expected_subject = test_subject();
    let mut altered_claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    altered_claim.subject.authority_epoch += 1;
    assert_eq!(
        verify_claim_set(&expected_subject, &[altered_claim], &test_policy()).err(),
        Some(VerifyError::SubjectMismatch)
    );

    let mut altered_claim = test_claim(2, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    altered_claim.subject.policy_digest = [0xEE; 32];
    assert_eq!(
        verify_claim_set(&expected_subject, &[altered_claim], &test_policy()).err(),
        Some(VerifyError::SubjectMismatch)
    );

    let mut altered_claim = test_claim(3, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    altered_claim.subject.lane += 1;
    assert_eq!(
        verify_claim_set(&expected_subject, &[altered_claim], &test_policy()).err(),
        Some(VerifyError::SubjectMismatch)
    );

    let mut altered_claim = test_claim(4, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    altered_claim.subject.direction += 1;
    assert_eq!(
        verify_claim_set(&expected_subject, &[altered_claim], &test_policy()).err(),
        Some(VerifyError::SubjectMismatch)
    );

    let mut altered_claim = test_claim(5, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    altered_claim.subject.resource_digest = [0xDD; 32];
    assert_eq!(
        verify_claim_set(&expected_subject, &[altered_claim], &test_policy()).err(),
        Some(VerifyError::SubjectMismatch)
    );
}

#[test]
fn rejects_an_exact_operation_id_with_a_changed_context() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.subject.context_digest = [0xFF; 32];

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &test_policy()).err(),
        Some(VerifyError::SubjectMismatch)
    );
}

#[test]
fn rejects_a_different_operation_id_even_when_context_matches() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.subject.operation_id += 1;

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &test_policy()).err(),
        Some(VerifyError::SubjectMismatch)
    );
}

#[test]
fn rejects_a_tampered_signature_fixture() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.signature_valid = false;

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &test_policy()).err(),
        Some(VerifyError::SignatureInvalid)
    );
}

#[test]
fn rejects_a_revoked_issuer_key_epoch() {
    let claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    let mut policy = test_policy();
    policy.revoked_issuer_keys.insert((42, 3));

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &policy).err(),
        Some(VerifyError::RevokedIssuerKey)
    );
}

#[test]
fn rejects_expired_claims() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.expires_at_wallclock_secs = 100;

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &test_policy()).err(),
        Some(VerifyError::ExpiredClaim)
    );
}

#[test]
fn rejects_claims_outside_the_freshness_window() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.issued_at_wallclock_secs = 1;

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &test_policy()).err(),
        Some(VerifyError::StaleClaim)
    );
}

#[test]
fn rejects_a_future_issued_claim() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.issued_at_wallclock_secs = 101;

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &test_policy()).err(),
        Some(VerifyError::FutureIssuedAt)
    );
}

#[test]
fn unknown_does_not_satisfy_not_committed() {
    let claims = [test_claim(
        1,
        ClaimType::OwnerOutcomeUnknown,
        IssuerRole::EffectOwner,
    )];
    let verified = verify_claim_set(&test_subject(), &claims, &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::OwnerOutcomeUnknown));
    assert!(!verified.has_exact_claim(ClaimType::OwnerNotCommitted));
    assert!(!verified.has_exact_claim(ClaimType::ReconciledNotCommitted));
}

#[test]
fn conflicting_owner_outcomes_for_the_same_attempt_generation_fail_closed() {
    let claims = [
        test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner),
        test_claim(2, ClaimType::OwnerNotCommitted, IssuerRole::EffectOwner),
    ];

    assert_eq!(
        verify_claim_set(&test_subject(), &claims, &test_policy()).err(),
        Some(VerifyError::ConflictingOwnerOutcomes)
    );
}

#[test]
fn the_same_claim_type_from_a_different_attempt_generation_is_not_a_conflict() {
    let first = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    let mut second = test_claim(2, ClaimType::OwnerNotCommitted, IssuerRole::EffectOwner);
    second.attempt_generation = 2;

    assert!(verify_claim_set(&test_subject(), &[first, second], &test_policy()).is_ok());
}

#[test]
fn rejects_duplicate_claim_ids() {
    let first = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    let second = test_claim(1, ClaimType::PeerReceived, IssuerRole::Peer);

    assert_eq!(
        verify_claim_set(&test_subject(), &[first, second], &test_policy()).err(),
        Some(VerifyError::DuplicateClaimId)
    );
}

#[test]
fn rejects_missing_parent_references() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.parent_claim_ids.push(99);

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &test_policy()).err(),
        Some(VerifyError::MissingParent)
    );
}

#[test]
fn rejects_provenance_cycles() {
    let mut first = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    let mut second = test_claim(2, ClaimType::AttemptDurablyRecorded, IssuerRole::WalVerifier);
    first.parent_claim_ids.push(2);
    second.parent_claim_ids.push(1);

    assert_eq!(
        verify_claim_set(&test_subject(), &[first, second], &test_policy()).err(),
        Some(VerifyError::ProvenanceCycle)
    );
}

#[test]
fn rejects_provenance_graphs_that_exceed_the_depth_budget() {
    let mut claims = Vec::new();
    for claim_id in 1..=4 {
        let mut claim = test_claim(
            claim_id,
            ClaimType::AttemptDurablyRecorded,
            IssuerRole::WalVerifier,
        );
        if claim_id > 1 {
            claim.parent_claim_ids.push(claim_id - 1);
        }
        claims.push(claim);
    }
    let mut policy = test_policy();
    policy.max_graph_depth = 2;

    assert_eq!(
        verify_claim_set(&test_subject(), &claims, &policy).err(),
        Some(VerifyError::ProvenanceTooDeep)
    );
}

#[test]
fn rejects_provenance_fanout_above_the_per_claim_budget() {
    let mut root = test_claim(100, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    let mut claims = Vec::new();
    for claim_id in 1..=9 {
        claims.push(test_claim(
            claim_id,
            ClaimType::AttemptDurablyRecorded,
            IssuerRole::WalVerifier,
        ));
        root.parent_claim_ids.push(claim_id);
    }
    claims.push(root);

    assert_eq!(
        verify_claim_set(&test_subject(), &claims, &test_policy()).err(),
        Some(VerifyError::ProvenanceFanoutTooLarge)
    );
}

#[test]
fn rejects_total_provenance_edges_above_the_graph_budget() {
    let mut first = test_claim(1, ClaimType::AttemptDurablyRecorded, IssuerRole::WalVerifier);
    first.parent_claim_ids.push(2);
    let mut second = test_claim(2, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    second.parent_claim_ids.push(3);
    let third = test_claim(3, ClaimType::AuthorizationAdmitted, IssuerRole::PolicyEngine);
    let mut policy = test_policy();
    policy.max_total_parent_edges = 1;

    assert_eq!(
        verify_claim_set(&test_subject(), &[first, second, third], &policy).err(),
        Some(VerifyError::ParentEdgeBudgetExceeded)
    );
}

#[test]
fn rejects_duplicate_parent_edges() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.parent_claim_ids = vec![2, 2];
    let parent = test_claim(2, ClaimType::AttemptDurablyRecorded, IssuerRole::WalVerifier);

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim, parent], &test_policy()).err(),
        Some(VerifyError::DuplicateParent)
    );
}

#[test]
fn rejects_unrecognized_verifier_rule_set_versions() {
    let mut claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    claim.rule_set_version = 2;

    assert_eq!(
        verify_claim_set(&test_subject(), &[claim], &test_policy()).err(),
        Some(VerifyError::RuleSetMismatch)
    );
}

#[test]
fn rejects_evidence_sets_above_the_configured_claim_bound() {
    let claims = [
        test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner),
        test_claim(2, ClaimType::PeerReceived, IssuerRole::Peer),
    ];
    let mut policy = test_policy();
    policy.max_claims = 1;

    assert_eq!(
        verify_claim_set(&test_subject(), &claims, &policy).err(),
        Some(VerifyError::TooManyClaims)
    );
}

#[test]
fn rejects_empty_evidence_sets() {
    assert_eq!(
        verify_claim_set(&test_subject(), &[], &test_policy()).err(),
        Some(VerifyError::EmptyEvidenceSet)
    );
}

#[test]
fn accepts_a_valid_provenance_parent_chain_without_promoting_claim_types() {
    let parent = test_claim(1, ClaimType::AttemptDurablyRecorded, IssuerRole::WalVerifier);
    let mut child = test_claim(2, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    child.parent_claim_ids.push(1);

    let verified = verify_claim_set(&test_subject(), &[parent, child], &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::AttemptDurablyRecorded));
    assert!(verified.has_exact_claim(ClaimType::OwnerCommitted));
    assert!(!verified.has_exact_claim(ClaimType::PeerReceived));
}

#[test]
fn wallclock_freshness_is_not_used_as_a_cross_domain_monotonic_ordering_proof() {
    // The semantic oracle has only wall-clock freshness fields. It has no
    // API that compares monotonic ticks from unrelated clock domains.
    let claim = test_claim(1, ClaimType::OwnerCommitted, IssuerRole::EffectOwner);
    let verified = verify_claim_set(&test_subject(), &[claim], &test_policy()).unwrap();

    assert!(verified.has_exact_claim(ClaimType::OwnerCommitted));
}
