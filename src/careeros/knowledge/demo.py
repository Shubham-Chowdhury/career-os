"""Synthetic Knowledge Base demonstration data (strictly fabricated, no real PII)."""

import hashlib
from datetime import UTC, date, datetime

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


def _synth_digest(label: str) -> str:
    return f"sha256:{hashlib.sha256(label.encode('utf-8')).hexdigest()}"


def build_synthetic_demo_snapshot() -> KnowledgeSnapshot:
    """Construct a complete, clearly fabricated synthetic KnowledgeSnapshot."""
    ts = datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)

    profile = PersonalProfile(
        id="prof_synth_owner",
        full_name="Alex Synthetic",
        headline="Cloud & Systems Engineering Student",
        career_goals=["Backend Engineering", "Cloud Infrastructure"],
        emails=["alex.synth@example.invalid"],
        phone="+00-000-000-0000",
        links={"github": "https://github.com/example-synth"},
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        ai_disclosure_allowed=False,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )

    repo_public = RepositoryRecord(
        id="repo_synth_public_01",
        github_node_id="R_kgDOSynthPub01",
        name="telemetry-pipeline",
        visibility="public",
        default_branch="main",
        last_commit_sha="a1b2c3d4e5f60718293a",
        url="https://github.com/example-synth/telemetry-pipeline",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )

    repo_private = RepositoryRecord(
        id="repo_synth_private_02",
        github_node_id="R_kgDOSynthPriv02",
        name="internal-grade-tracker",
        visibility="private",
        default_branch="main",
        last_commit_sha="f6e5d4c3b2a109876543",
        url="https://github.com/example-synth/internal-grade-tracker",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )

    ev_public = EvidenceRecord(
        id="ev_synth_01",
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="R_kgDOSynthPub01",
        source_digest=_synth_digest("telemetry-pipeline-readme-v1"),
        observed_at=ts,
        extraction_method="static_ast",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )

    ev_cert = EvidenceRecord(
        id="ev_synth_02",
        source_type=EvidenceSourceType.CERTIFICATE_DOCUMENT,
        stable_source_id="cert_file_synth.pdf",
        source_digest=_synth_digest("cert_file_synth_pdf"),
        observed_at=ts,
        extraction_method="tesseract_ocr",
        verification_state=VerificationState.EXTRACTED,
        contribution_scope=ContributionScope.UNSPECIFIED,
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=ts,
        updated_at=ts,
    )

    skill_py = SkillRecord(
        id="skill_python",
        name="Python",
        category="language",
        evidence_ids=[ev_public.id],
        proficiency=5,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )

    proj_public = ProjectRecord(
        id="proj_telemetry",
        title="Synthetic Telemetry Pipeline",
        repo_ids=[repo_public.id],
        status="mature",
        display_order=1,
        summary="Deterministic log aggregation pipeline in Python.",
        skill_ids=[skill_py.id],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )

    proj_private = ProjectRecord(
        id="proj_internal_grades",
        title="Internal Grade Tracker",
        repo_ids=[repo_private.id],
        status="active",
        display_order=2,
        summary="Confidential academic helper.",
        privacy_tier=PrivacyClassification.CONFIDENTIAL,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )

    cert = CertificationRecord(
        id="cert_synth_cloud",
        title="Synthetic Cloud Associate",
        issuer="Example Cloud Institute",
        issue_date=date(2026, 5, 1),
        credential_id="SYNTH-CRED-001",
        verification_state=VerificationState.OWNER_CONFIRMED,
        evidence_ids=[ev_cert.id],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=ts,
        updated_at=ts,
    )

    edu = EducationRecord(
        id="edu_synth_bsc",
        institution="Example Institute of Technology",
        degree="B.Tech Computer Science",
        start_date=date(2024, 8, 1),
        academic_id="SYNTH-STU-999",
        gpa="9.1",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )

    claim = VerifiedClaim(
        id="claim_synth_01",
        entity_id=proj_public.id,
        text="Implemented deterministic log parser with zero external runtime dependencies.",
        evidence_ids=[ev_public.id],
        verification_state=VerificationState.SOURCE_SUPPORTED,
        owner_confirmed=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )

    approved_targets: list[tuple[str, str]] = [
        (profile.id, record_content_digest(profile)),
        (proj_public.id, record_content_digest(proj_public)),
        (skill_py.id, record_content_digest(skill_py)),
        (cert.id, record_content_digest(cert)),
        (edu.id, record_content_digest(edu)),
        (claim.id, record_content_digest(claim)),
    ]

    approvals = [
        ApprovalRecord(
            id=f"appr_{idx:03d}",
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
            target_id=target_id,
            target_digest=target_digest,
            decision="approved",
            approved_at=ts,
            approver="owner_synth",
            privacy_tier=PrivacyClassification.RESTRICTED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        )
        for idx, (target_id, target_digest) in enumerate(approved_targets, start=1)
    ]

    return KnowledgeSnapshot(
        profiles=[profile],
        repositories=[repo_public, repo_private],
        projects=[proj_public, proj_private],
        skills=[skill_py],
        certifications=[cert],
        educations=[edu],
        evidence=[ev_public, ev_cert],
        claims=[claim],
        approvals=approvals,
    )
