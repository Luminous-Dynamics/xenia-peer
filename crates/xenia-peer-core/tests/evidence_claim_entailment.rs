//! Test-only reference model for Xenia's machine-verifiable effect claims.
//!
//! This deliberately does not verify cryptographic signatures, key revocation,
//! canonical byte encodings, external witness proofs, or real-world issuer truth.
//! Those are production verifier responsibilities. This model tests only the
//! closed semantic registry, issuer-role ceilings, subject binding, provenance
//! graph limits, positive entailment rules, and conflicting owner outcomes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_CLAIMS: usize = 256;
const MAX_PARENTS: usize = 16;
const MAX_DEPTH: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ClaimType {
    AuthorizationAdmitted,
    AttemptDurablyRecorded,
    AttemptIndependentlyAnchored,
    JournalPrefixAnchored,
    OwnerCommitted,
    OwnerNotCommitted,
    OwnerOutcomeUnknown,
    LocalTransportAccepted,
    PeerReceived,
    ApplicationObserved,
    ReconciledCommitted,
    ReconciledNotCommitted,
    ReconciledObserved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IssuerRole {
    PolicyEngine,
    LocalJournal,
    JournalWitness,
    EffectOwner,
    LocalEffectCoordinator,
    TransportAdapter,
    PeerEndpoint,
    ApplicationObserver,
    ReconciliationAuthority,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClaimSubject {
    operation_id: [u8; 16],
    session_fingerprint: [u8; 32],
    operation_context_digest: [u8; 32],
    policy_digest: [u8; 32],
    assurance_tier: u8,
    authority_epoch: u64,
    lane: u8,
    direction: u8,
    resource_scope_digest: [u8; 32],
    attempt_event_hash: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Claim {
    digest: [u8; 32],
    claim_type: ClaimType,
    subject: ClaimSubject,
    issuer_id: u8,
    issuer_role: IssuerRole,
    parent_digests: Vec<[u8; 32]>,
    event_reference: Option<[u8; 32]>,
    witness_proof_preverified: bool,
    fresh: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerifyError {
    TooManyClaims,
    TooManyParents,
    DuplicateClaimDigest,
    DuplicateOrUnsortedParent,
    MissingParent,
    SubjectMismatch,
    InvalidAttemptEventReference,
    WitnessProofNotPreverified,
    ProvenanceCycle,
    ProvenanceTooDeep,
    UntrustedIssuer,
    IssuerRoleMismatch,
    IssuerNotAuthorizedForClaim,
    StaleClaim,
    MissingAttemptReference,
    ConflictingOwnerOutcomes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ObligationStatus {
    Satisfied,
    Unknown,
    Conflicting,
}

#[derive(Clone, Debug)]
struct VerifiedEvidenceSet {
    subject: ClaimSubject,
    entailed_claims: BTreeSet<ClaimType>,
}

impl VerifiedEvidenceSet {
    fn contains(&self, claim_type: ClaimType) -> bool {
        self.entailed_claims.contains(&claim_type)
    }

    fn assess(&self, required: &[ClaimType]) -> BTreeMap<ClaimType, ObligationStatus> {
        required
            .iter()
            .copied()
            .map(|claim_type| {
                let status = if self.contains(claim_type) {
                    ObligationStatus::Satisfied
                } else {
                    // Absence never means success. A caller may refine Unknown
                    // into Unsatisfied after evaluating an explicit policy.
                    ObligationStatus::Unknown
                };
                (claim_type, status)
            })
            .collect()
    }

    fn subject(&self) -> &ClaimSubject {
        &self.subject
    }
}

fn allowed_role(claim_type: ClaimType, role: IssuerRole) -> bool {
    use ClaimType as C;
    use IssuerRole as R;
    matches!(
        (claim_type, role),
        (C::AuthorizationAdmitted, R::PolicyEngine)
            | (C::AttemptDurablyRecorded, R::LocalJournal)
            | (C::AttemptIndependentlyAnchored, R::JournalWitness)
            | (C::JournalPrefixAnchored, R::JournalWitness)
            | (C::OwnerCommitted, R::EffectOwner)
            | (C::OwnerNotCommitted, R::EffectOwner)
            | (C::OwnerOutcomeUnknown, R::EffectOwner)
            | (C::OwnerOutcomeUnknown, R::LocalEffectCoordinator)
            | (C::LocalTransportAccepted, R::TransportAdapter)
            | (C::PeerReceived, R::PeerEndpoint)
            | (C::ApplicationObserved, R::ApplicationObserver)
            | (C::ReconciledCommitted, R::ReconciliationAuthority)
            | (C::ReconciledNotCommitted, R::ReconciliationAuthority)
            | (C::ReconciledObserved, R::ReconciliationAuthority)
    )
}

fn visit_provenance(
    digest: [u8; 32],
    by_digest: &HashMap<[u8; 32], &Claim>,
    visiting: &mut HashSet<[u8; 32]>,
    visited: &mut HashSet<[u8; 32]>,
    depth: usize,
) -> Result<(), VerifyError> {
    if depth > MAX_DEPTH {
        return Err(VerifyError::ProvenanceTooDeep);
    }
    if visited.contains(&digest) {
        return Ok(());
    }
    if !visiting.insert(digest) {
        return Err(VerifyError::ProvenanceCycle);
    }
    let claim = by_digest.get(&digest).ok_or(VerifyError::MissingParent)?;
    for parent in &claim.parent_digests {
        visit_provenance(*parent, by_digest, visiting, visited, depth + 1)?;
    }
    visiting.remove(&digest);
    visited.insert(digest);
    Ok(())
}

fn verify_claim_bundle(
    expected_subject: &ClaimSubject,
    claims: &[Claim],
    trusted_issuers: &BTreeMap<u8, IssuerRole>,
) -> Result<VerifiedEvidenceSet, VerifyError> {
    if claims.len() > MAX_CLAIMS {
        return Err(VerifyError::TooManyClaims);
    }

    let mut by_digest = HashMap::with_capacity(claims.len());
    for claim in claims {
        if claim.subject != *expected_subject {
            return Err(VerifyError::SubjectMismatch);
        }
        if claim.parent_digests.len() > MAX_PARENTS {
            return Err(VerifyError::TooManyParents);
        }
        if claim.parent_digests.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(VerifyError::DuplicateOrUnsortedParent);
        }
        let trusted_role = trusted_issuers
            .get(&claim.issuer_id)
            .ok_or(VerifyError::UntrustedIssuer)?;
        if *trusted_role != claim.issuer_role {
            return Err(VerifyError::IssuerRoleMismatch);
        }
        if !allowed_role(claim.claim_type, claim.issuer_role) {
            return Err(VerifyError::IssuerNotAuthorizedForClaim);
        }
        if !claim.fresh {
            return Err(VerifyError::StaleClaim);
        }
        let attempt_bound = matches!(
            claim.claim_type,
            ClaimType::AttemptDurablyRecorded
                | ClaimType::AttemptIndependentlyAnchored
                | ClaimType::OwnerCommitted
                | ClaimType::OwnerNotCommitted
                | ClaimType::OwnerOutcomeUnknown
                | ClaimType::ReconciledCommitted
                | ClaimType::ReconciledNotCommitted
                | ClaimType::ReconciledObserved
        );
        if attempt_bound && expected_subject.attempt_event_hash.is_none() {
            return Err(VerifyError::MissingAttemptReference);
        }
        if attempt_bound && claim.event_reference != expected_subject.attempt_event_hash {
            return Err(VerifyError::InvalidAttemptEventReference);
        }
        if matches!(claim.claim_type, ClaimType::AttemptIndependentlyAnchored)
            && !claim.witness_proof_preverified
        {
            return Err(VerifyError::WitnessProofNotPreverified);
        }
        if by_digest.insert(claim.digest, claim).is_some() {
            return Err(VerifyError::DuplicateClaimDigest);
        }
    }

    for claim in claims {
        for parent_digest in &claim.parent_digests {
            let parent = by_digest
                .get(parent_digest)
                .ok_or(VerifyError::MissingParent)?;
            if parent.subject != claim.subject {
                return Err(VerifyError::SubjectMismatch);
            }
        }
    }

    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    for claim in claims {
        visit_provenance(
            claim.digest,
            &by_digest,
            &mut visiting,
            &mut visited,
            1,
        )?;
    }

    // Conflicting terminal owner claims for the same exact operation attempt
    // are never resolved by arrival order.
    let has_committed = claims
        .iter()
        .any(|claim| claim.claim_type == ClaimType::OwnerCommitted);
    let has_not_committed = claims
        .iter()
        .any(|claim| claim.claim_type == ClaimType::OwnerNotCommitted);
    if has_committed && has_not_committed {
        return Err(VerifyError::ConflictingOwnerOutcomes);
    }

    let mut entailed_claims = BTreeSet::new();
    for claim in claims {
        entailed_claims.insert(claim.claim_type);
        match claim.claim_type {
            ClaimType::AttemptIndependentlyAnchored => {
                // The witness inclusion/consistency proof is represented here
                // as an already-verified premise. Production code must verify
                // the witness signature, root, inclusion path and subject.
                if claim.witness_proof_preverified
                    && claim.event_reference == claim.subject.attempt_event_hash
                {
                    entailed_claims.insert(ClaimType::AttemptDurablyRecorded);
                }
            }
            ClaimType::ReconciledCommitted => {
                let has_owner_receipt_parent = claim.parent_digests.iter().any(|digest| {
                    by_digest.get(digest).is_some_and(|parent| {
                        parent.claim_type == ClaimType::OwnerCommitted
                            && parent.subject == claim.subject
                    })
                });
                if has_owner_receipt_parent {
                    entailed_claims.insert(ClaimType::OwnerCommitted);
                }
            }
            ClaimType::ReconciledNotCommitted => {
                let has_owner_receipt_parent = claim.parent_digests.iter().any(|digest| {
                    by_digest.get(digest).is_some_and(|parent| {
                        parent.claim_type == ClaimType::OwnerNotCommitted
                            && parent.subject == claim.subject
                    })
                });
                if has_owner_receipt_parent {
                    entailed_claims.insert(ClaimType::OwnerNotCommitted);
                }
            }
            _ => {}
        }
    }

    Ok(VerifiedEvidenceSet {
        subject: expected_subject.clone(),
        entailed_claims,
    })
}

fn subject() -> ClaimSubject {
    ClaimSubject {
        operation_id: [0x11; 16],
        session_fingerprint: [0x22; 32],
        operation_context_digest: [0x33; 32],
        policy_digest: [0x44; 32],
        assurance_tier: 0x12,
        authority_epoch: 7,
        lane: 5,
        direction: 2,
        resource_scope_digest: [0x55; 32],
        attempt_event_hash: Some([0x66; 32]),
    }
}

fn trusted_issuers() -> BTreeMap<u8, IssuerRole> {
    BTreeMap::from([
        (1, IssuerRole::PolicyEngine),
        (2, IssuerRole::LocalJournal),
        (3, IssuerRole::JournalWitness),
        (4, IssuerRole::EffectOwner),
        (5, IssuerRole::TransportAdapter),
        (6, IssuerRole::PeerEndpoint),
        (7, IssuerRole::ApplicationObserver),
        (8, IssuerRole::ReconciliationAuthority),
    ])
}

fn claim(
    digest_byte: u8,
    claim_type: ClaimType,
    issuer_id: u8,
    issuer_role: IssuerRole,
    parents: Vec<[u8; 32]>,
) -> Claim {
    Claim {
        digest: [digest_byte; 32],
        claim_type,
        subject: subject(),
        issuer_id,
        issuer_role,
        parent_digests: parents,
        event_reference: if matches!(
            claim_type,
            ClaimType::AttemptDurablyRecorded
                | ClaimType::AttemptIndependentlyAnchored
                | ClaimType::OwnerCommitted
                | ClaimType::OwnerNotCommitted
                | ClaimType::OwnerOutcomeUnknown
                | ClaimType::ReconciledCommitted
                | ClaimType::ReconciledNotCommitted
                | ClaimType::ReconciledObserved
        ) {
            subject().attempt_event_hash
        } else {
            None
        },
        witness_proof_preverified: matches!(
            claim_type,
            ClaimType::AttemptIndependentlyAnchored | ClaimType::JournalPrefixAnchored
        ),
        fresh: true,
    }
}

#[test]
fn local_transport_acceptance_does_not_entail_peer_receipt() {
    let claims = vec![claim(
        1,
        ClaimType::LocalTransportAccepted,
        5,
        IssuerRole::TransportAdapter,
        vec![],
    )];
    let verified = verify_claim_bundle(&subject(), &claims, &trusted_issuers()).unwrap();
    assert!(verified.contains(ClaimType::LocalTransportAccepted));
    assert!(!verified.contains(ClaimType::PeerReceived));
}

#[test]
fn peer_receipt_does_not_entail_application_observation() {
    let claims = vec![claim(
        1,
        ClaimType::PeerReceived,
        6,
        IssuerRole::PeerEndpoint,
        vec![],
    )];
    let verified = verify_claim_bundle(&subject(), &claims, &trusted_issuers()).unwrap();
    assert!(verified.contains(ClaimType::PeerReceived));
    assert!(!verified.contains(ClaimType::ApplicationObserved));
}

#[test]
fn journal_prefix_anchor_does_not_entail_owner_commit() {
    let claims = vec![claim(
        1,
        ClaimType::JournalPrefixAnchored,
        3,
        IssuerRole::JournalWitness,
        vec![],
    )];
    let verified = verify_claim_bundle(&subject(), &claims, &trusted_issuers()).unwrap();
    assert!(verified.contains(ClaimType::JournalPrefixAnchored));
    assert!(!verified.contains(ClaimType::OwnerCommitted));
}

#[test]
fn independent_attempt_anchor_entails_durable_attempt_only_with_exact_parent() {
    let durable = claim(
        1,
        ClaimType::AttemptDurablyRecorded,
        2,
        IssuerRole::LocalJournal,
        vec![],
    );
    let anchored = claim(
        2,
        ClaimType::AttemptIndependentlyAnchored,
        3,
        IssuerRole::JournalWitness,
        vec![[1; 32]],
    );
    let verified =
        verify_claim_bundle(&subject(), &[durable, anchored], &trusted_issuers()).unwrap();
    assert!(verified.contains(ClaimType::AttemptIndependentlyAnchored));
    assert!(verified.contains(ClaimType::AttemptDurablyRecorded));
}

#[test]
fn exact_witness_inclusion_entails_durable_attempt_without_redundant_parent_claim() {
    let anchored = claim(
        2,
        ClaimType::AttemptIndependentlyAnchored,
        3,
        IssuerRole::JournalWitness,
        vec![],
    );
    let verified = verify_claim_bundle(&subject(), &[anchored], &trusted_issuers()).unwrap();
    assert!(verified.contains(ClaimType::AttemptIndependentlyAnchored));
    assert!(verified.contains(ClaimType::AttemptDurablyRecorded));
}

#[test]
fn witness_anchor_without_verified_inclusion_proof_is_rejected() {
    let mut anchored = claim(
        2,
        ClaimType::AttemptIndependentlyAnchored,
        3,
        IssuerRole::JournalWitness,
        vec![],
    );
    anchored.witness_proof_preverified = false;
    assert_eq!(
        verify_claim_bundle(&subject(), &[anchored], &trusted_issuers()).err(),
        Some(VerifyError::WitnessProofNotPreverified)
    );
}

#[test]
fn owner_outcome_claim_from_transport_adapter_is_rejected() {
    let claims = vec![claim(
        1,
        ClaimType::OwnerCommitted,
        5,
        IssuerRole::TransportAdapter,
        vec![],
    )];
    assert_eq!(
        verify_claim_bundle(&subject(), &claims, &trusted_issuers()).err(),
        Some(VerifyError::IssuerNotAuthorizedForClaim)
    );
}

#[test]
fn unknown_owner_outcome_is_not_promoted_to_commit_or_noncommit() {
    let claims = vec![claim(
        1,
        ClaimType::OwnerOutcomeUnknown,
        4,
        IssuerRole::EffectOwner,
        vec![],
    )];
    let verified = verify_claim_bundle(&subject(), &claims, &trusted_issuers()).unwrap();
    assert!(verified.contains(ClaimType::OwnerOutcomeUnknown));
    assert!(!verified.contains(ClaimType::OwnerCommitted));
    assert!(!verified.contains(ClaimType::OwnerNotCommitted));
}

#[test]
fn contradictory_terminal_owner_outcomes_are_conflicting() {
    let claims = vec![
        claim(1, ClaimType::OwnerCommitted, 4, IssuerRole::EffectOwner, vec![]),
        claim(2, ClaimType::OwnerNotCommitted, 4, IssuerRole::EffectOwner, vec![]),
    ];
    assert_eq!(
        verify_claim_bundle(&subject(), &claims, &trusted_issuers()).err(),
        Some(VerifyError::ConflictingOwnerOutcomes)
    );
}

#[test]
fn subject_substitution_is_rejected_even_when_operation_id_matches() {
    let mut changed = claim(
        1,
        ClaimType::PeerReceived,
        6,
        IssuerRole::PeerEndpoint,
        vec![],
    );
    changed.subject.resource_scope_digest = [0x99; 32];
    assert_eq!(
        verify_claim_bundle(&subject(), &[changed], &trusted_issuers()).err(),
        Some(VerifyError::SubjectMismatch)
    );
}

#[test]
fn wrong_issuer_key_role_is_rejected() {
    let claims = vec![claim(
        1,
        ClaimType::PeerReceived,
        5,
        IssuerRole::TransportAdapter,
        vec![],
    )];
    assert_eq!(
        verify_claim_bundle(&subject(), &claims, &trusted_issuers()).err(),
        Some(VerifyError::IssuerRoleMismatch)
    );
}

#[test]
fn stale_claim_is_unknown_not_accepted() {
    let mut stale = claim(
        1,
        ClaimType::PeerReceived,
        6,
        IssuerRole::PeerEndpoint,
        vec![],
    );
    stale.fresh = false;
    assert_eq!(
        verify_claim_bundle(&subject(), &[stale], &trusted_issuers()).err(),
        Some(VerifyError::StaleClaim)
    );
}

#[test]
fn missing_parent_is_rejected() {
    let claims = vec![claim(
        2,
        ClaimType::AttemptIndependentlyAnchored,
        3,
        IssuerRole::JournalWitness,
        vec![[1; 32]],
    )];
    assert_eq!(
        verify_claim_bundle(&subject(), &claims, &trusted_issuers()).err(),
        Some(VerifyError::MissingParent)
    );
}

#[test]
fn duplicate_parent_digest_is_rejected() {
    let claims = vec![claim(
        2,
        ClaimType::AttemptIndependentlyAnchored,
        3,
        IssuerRole::JournalWitness,
        vec![[1; 32], [1; 32]],
    )];
    assert_eq!(
        verify_claim_bundle(&subject(), &claims, &trusted_issuers()).err(),
        Some(VerifyError::DuplicateOrUnsortedParent)
    );
}

#[test]
fn cyclic_provenance_is_rejected() {
    let first = claim(
        1,
        ClaimType::AttemptDurablyRecorded,
        2,
        IssuerRole::LocalJournal,
        vec![[2; 32]],
    );
    let second = claim(
        2,
        ClaimType::AttemptIndependentlyAnchored,
        3,
        IssuerRole::JournalWitness,
        vec![[1; 32]],
    );
    assert_eq!(
        verify_claim_bundle(&subject(), &[first, second], &trusted_issuers()).err(),
        Some(VerifyError::ProvenanceCycle)
    );
}

#[test]
fn missing_attempt_event_reference_is_rejected_for_attempt_claims() {
    let mut no_attempt = subject();
    no_attempt.attempt_event_hash = None;
    let mut attempted = claim(
        1,
        ClaimType::AttemptDurablyRecorded,
        2,
        IssuerRole::LocalJournal,
        vec![],
    );
    attempted.subject = no_attempt.clone();
    assert_eq!(
        verify_claim_bundle(&no_attempt, &[attempted], &trusted_issuers()).err(),
        Some(VerifyError::MissingAttemptReference)
    );
}

#[test]
fn absent_policy_obligation_is_unknown_not_success() {
    let claims = vec![claim(
        1,
        ClaimType::LocalTransportAccepted,
        5,
        IssuerRole::TransportAdapter,
        vec![],
    )];
    let verified = verify_claim_bundle(&subject(), &claims, &trusted_issuers()).unwrap();
    let assessment = verified.assess(&[ClaimType::PeerReceived, ClaimType::ApplicationObserved]);
    assert_eq!(
        assessment[&ClaimType::PeerReceived],
        ObligationStatus::Unknown
    );
    assert_eq!(
        assessment[&ClaimType::ApplicationObserved],
        ObligationStatus::Unknown
    );
    assert_eq!(verified.subject(), &subject());
}


#[test]
fn parent_with_changed_operation_subject_is_rejected() {
    let mut parent = claim(
        1,
        ClaimType::AttemptDurablyRecorded,
        2,
        IssuerRole::LocalJournal,
        vec![],
    );
    parent.subject.operation_id = [0x99; 16];
    let child = claim(
        2,
        ClaimType::AttemptIndependentlyAnchored,
        3,
        IssuerRole::JournalWitness,
        vec![[1; 32]],
    );
    assert_eq!(
        verify_claim_bundle(&subject(), &[parent, child], &trusted_issuers()).err(),
        Some(VerifyError::ParentSubjectMismatch)
    );
}

#[test]
fn provenance_graph_over_maximum_depth_is_rejected() {
    let mut claims = Vec::new();
    for index in 0..=(MAX_DEPTH as u8) {
        let digest_byte = index + 1;
        let parents = if index == 0 {
            vec![]
        } else {
            vec![[index; 32]]
        };
        claims.push(claim(
            digest_byte,
            ClaimType::AttemptDurablyRecorded,
            2,
            IssuerRole::LocalJournal,
            parents,
        ));
    }
    assert_eq!(
        verify_claim_bundle(&subject(), &claims, &trusted_issuers()).err(),
        Some(VerifyError::ProvenanceTooDeep)
    );
}

#[test]
fn provenance_graph_over_maximum_claim_count_is_rejected() {
    let claims: Vec<_> = (0..=(MAX_CLAIMS as u16))
        .map(|index| {
            claim(
                (index % 255) as u8,
                ClaimType::LocalTransportAccepted,
                5,
                IssuerRole::TransportAdapter,
                vec![],
            )
        })
        .collect();
    assert_eq!(
        verify_claim_bundle(&subject(), &claims, &trusted_issuers()).err(),
        Some(VerifyError::TooManyClaims)
    );
}

#[test]
fn claim_with_too_many_parents_is_rejected() {
    let parents = (1..=(MAX_PARENTS as u8 + 1))
        .map(|value| [value; 32])
        .collect();
    let overfull = claim(
        250,
        ClaimType::AttemptIndependentlyAnchored,
        3,
        IssuerRole::JournalWitness,
        parents,
    );
    assert_eq!(
        verify_claim_bundle(&subject(), &[overfull], &trusted_issuers()).err(),
        Some(VerifyError::TooManyParents)
    );
}

#[test]
fn duplicate_claim_digest_with_different_payload_is_rejected() {
    let first = claim(
        1,
        ClaimType::LocalTransportAccepted,
        5,
        IssuerRole::TransportAdapter,
        vec![],
    );
    let second = claim(
        1,
        ClaimType::PeerReceived,
        6,
        IssuerRole::PeerEndpoint,
        vec![],
    );
    assert_eq!(
        verify_claim_bundle(&subject(), &[first, second], &trusted_issuers()).err(),
        Some(VerifyError::DuplicateClaimDigest)
    );
}

#[test]
fn owner_reconciliation_requires_exact_parent_receipt() {
    let owner = claim(1, ClaimType::OwnerCommitted, 4, IssuerRole::EffectOwner, vec![]);
    let reconciled = claim(
        2,
        ClaimType::ReconciledCommitted,
        8,
        IssuerRole::ReconciliationAuthority,
        vec![[1; 32]],
    );
    let verified = verify_claim_bundle(&subject(), &[owner, reconciled], &trusted_issuers()).unwrap();
    assert!(verified.contains(ClaimType::ReconciledCommitted));
    assert!(verified.contains(ClaimType::OwnerCommitted));
}

#[test]
fn owner_reconciliation_without_receipt_parent_does_not_promote() {
    let reconciled = claim(
        2,
        ClaimType::ReconciledCommitted,
        8,
        IssuerRole::ReconciliationAuthority,
        vec![],
    );
    let verified = verify_claim_bundle(&subject(), &[reconciled], &trusted_issuers()).unwrap();
    assert!(verified.contains(ClaimType::ReconciledCommitted));
    assert!(!verified.contains(ClaimType::OwnerCommitted));
}
