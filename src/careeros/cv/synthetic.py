"""Synthetic CV fixtures and sanitized CLI demonstration (`MOD-06A`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime

from careeros.cv.comparison import compare_cv_documents
from careeros.cv.models import (
    ContactDisclosurePolicy,
    ContentBudgetPolicy,
    CVAudience,
    CVGenerationRequest,
    TargetRoleProfile,
)
from careeros.cv.service import generate_dual_cv_candidates
from careeros.knowledge.entities import (
    ApprovalRecord,
    CertificationRecord,
    EducationRecord,
    EvidenceRecord,
    PersonalProfile,
    ProjectRecord,
    RepositoryRecord,
    SkillRecord,
    VerifiedClaim,
)
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot


def build_synthetic_cv_snapshot() -> KnowledgeSnapshot:
    """Build a synthetic, privacy-layered snapshot for CV engine testing & CLI demo."""
    ts = datetime(2026, 12, 10, 0, 0, 0, tzinfo=UTC)
    d_ev = f"sha256:{hashlib.sha256(b'cv_synth_ev').hexdigest()}"

    profile = PersonalProfile(
        id="prof_cvsynth01",
        full_name="Alex Mercer",
        headline="Software & AI Systems Engineer",
        emails=["public@example.dev", "private_canary@example.invalid"],
        phone="+1-555-0199-CANARY",
        links={
            "github": "https://github.com/example-synth",
            "unsafe": "javascript:alert(1)",
        },
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    repo_pub = RepositoryRecord(
        id="repo_cvpub01",
        github_node_id="R_cvpub01",
        name="careeros-synth-api",
        visibility="public",
        default_branch="main",
        url="https://github.com/example-synth/careeros-synth-api",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    repo_priv = RepositoryRecord(
        id="repo_cvpriv01",
        github_node_id="R_cvpriv01",
        name="internal-grading-tool",
        visibility="private",
        default_branch="main",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    ev_pub = EvidenceRecord(
        id="ev_cvpub01",
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="R_cvpub01",
        source_digest=d_ev,
        observed_at=ts,
        extraction_method="synthetic_fixture",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    ev_priv = EvidenceRecord(
        id="ev_cvpriv01",
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="R_cvpriv01",
        source_digest=d_ev,
        observed_at=ts,
        extraction_method="synthetic_fixture",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    sk_py = SkillRecord(
        id="skill_cvpy01",
        name="Python",
        category="language",
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj_pub = ProjectRecord(
        id="proj_cvpub01",
        title="Deterministic Career Pipeline",
        repo_ids=["repo_cvpub01"],
        summary="Privacy-safe career automation engine.",
        skill_ids=["skill_cvpy01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj_priv = ProjectRecord(
        id="proj_cvpriv01",
        title="Internal Grading Assistant",
        repo_ids=["repo_cvpriv01"],
        summary="Authorized private engineering tool.",
        skill_ids=["skill_cvpy01"],
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    claim_pub = VerifiedClaim(
        id="claim_cvpub01",
        entity_id="proj_cvpub01",
        text="Built deterministic Python validation pipeline with schema verification.",
        evidence_ids=["ev_cvpub01"],
        verification_state=VerificationState.SOURCE_SUPPORTED,
        locked=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    claim_priv = VerifiedClaim(
        id="claim_cvpriv01",
        entity_id="proj_cvpriv01",
        text="Automated rubric verification for private evaluation workflows.",
        evidence_ids=["ev_cvpriv01"],
        verification_state=VerificationState.OWNER_CONFIRMED,
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    edu = EducationRecord(
        id="edu_cv01",
        institution="Synthetic Institute of Technology",
        degree="B.S. Computer Science",
        start_date=date(2023, 9, 1),
        end_date=date(2027, 5, 15),
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    cert = CertificationRecord(
        id="cert_cv01",
        title="Cloud Architecture Fundamentals",
        issuer="Synthetic Cloud Academy",
        issue_date=date(2026, 1, 15),
        expiry_date=date(2028, 1, 15),
        verification_url="https://certs.example.dev/verify/cv01",
        verification_state=VerificationState.ISSUER_VERIFIED,
        confidence=0.98,
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=ts,
        updated_at=ts,
    )
    approvals = [
        ApprovalRecord(
            id="appr_cvpub_prof",
            destination=PublicationDestination.PUBLIC_CV,
            target_id=profile.id,
            target_digest=record_content_digest(profile),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_cvpriv_prof",
            destination=PublicationDestination.PRIVATE_CV,
            target_id=profile.id,
            target_digest=record_content_digest(profile),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PRIVATE,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_cvpub_clm",
            destination=PublicationDestination.PUBLIC_CV,
            target_id=claim_pub.id,
            target_digest=record_content_digest(claim_pub),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_cvpriv_clm",
            destination=PublicationDestination.PRIVATE_CV,
            target_id=claim_priv.id,
            target_digest=record_content_digest(claim_priv),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PRIVATE,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_cvpub_p",
            destination=PublicationDestination.PUBLIC_CV,
            target_id=proj_pub.id,
            target_digest=record_content_digest(proj_pub),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_cvpriv_p",
            destination=PublicationDestination.PRIVATE_CV,
            target_id=proj_priv.id,
            target_digest=record_content_digest(proj_priv),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PRIVATE,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_cvpub_sk",
            destination=PublicationDestination.PUBLIC_CV,
            target_id=sk_py.id,
            target_digest=record_content_digest(sk_py),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_cvpub_edu",
            destination=PublicationDestination.PUBLIC_CV,
            target_id=edu.id,
            target_digest=record_content_digest(edu),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_cvpub_cert",
            destination=PublicationDestination.PUBLIC_CV,
            target_id=cert.id,
            target_digest=record_content_digest(cert),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
    ]
    return KnowledgeSnapshot(
        profiles=[profile],
        repositories=[repo_pub, repo_priv],
        projects=[proj_pub, proj_priv],
        skills=[sk_py],
        certifications=[cert],
        educations=[edu],
        evidence=[ev_pub, ev_priv],
        claims=[claim_pub, claim_priv],
        approvals=approvals,
    )


def run_synthetic_cv_demo() -> dict[str, object]:
    """Run sanitized synthetic dual-CV generation & comparison demo for CLI smoke."""
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    pub_req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        contact_policy=ContactDisclosurePolicy(
            include_public_emails=["public@example.dev"],
            include_phone=False,
            allowed_link_keys=["github"],
        ),
        budget=ContentBudgetPolicy(max_projects=3, max_estimated_lines=60),
        generated_at=ts,
    )
    priv_req = CVGenerationRequest(
        audience=CVAudience.TAILORED_PRIVATE,
        contact_policy=ContactDisclosurePolicy(
            include_public_emails=["public@example.dev"],
            include_phone=True,
            allowed_link_keys=["github"],
        ),
        target_role=TargetRoleProfile(
            role_id="role_swe_intern",
            role_title="Software Engineering Intern",
            required_skills=["Python", "TypeScript"],
            preferred_skills=["Deterministic", "Validation"],
        ),
        budget=ContentBudgetPolicy(max_projects=4, max_estimated_lines=70),
        generated_at=ts,
    )
    owner_pub_contact = ContactDisclosurePolicy(
        include_public_emails=["public@example.dev"],
        include_phone=False,
        allowed_link_keys=["github"],
    )
    dual = generate_dual_cv_candidates(
        snap,
        public_request=pub_req,
        private_request=priv_req,
        owner_public_contact_policy=owner_pub_contact,
    )
    pub_res = dual["public"]
    priv_res = dual["private"]
    assert pub_res.document is not None and priv_res.document is not None
    cmp_rep = compare_cv_documents(pub_res.document, pub_res.document)
    return {
        "synthetic": True,
        "public_status": pub_res.status,
        "public_section_count": len(pub_res.document.sections),
        "public_semantic_digest": pub_res.semantic_digest,
        "private_status": priv_res.status,
        "private_section_count": len(priv_res.document.sections),
        "private_missing_skill_gaps_count": len(priv_res.document.missing_skill_gaps),
        "private_semantic_digest": priv_res.semantic_digest,
        "idempotent_no_change": not cmp_rep.meaningful_change,
    }
