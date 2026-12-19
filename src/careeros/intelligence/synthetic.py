"""Synthetic-only test/demo snapshot builder with recomputed approval digests (`F-049`)."""

from __future__ import annotations

from datetime import UTC, date, datetime

from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.entities import ApprovalRecord, CertificationRecord, EvidenceRecord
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


def build_synthetic_disclosable_snapshot(
    *,
    include_disclosable_cert: bool = False,
) -> KnowledgeSnapshot:
    """Build a synthetic KnowledgeSnapshot with fresh approvals matching disclosed records.

    For synthetic demonstrations and tests only; never regenerates real owner approvals.
    """
    base = build_synthetic_demo_snapshot()
    ts = datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)

    repos = [
        r.model_copy(
            update={
                "ai_disclosure_allowed": (r.privacy_tier == PrivacyClassification.PUBLIC_APPROVED)
            }
        )
        for r in base.repositories
    ]
    projects = [
        p.model_copy(
            update={
                "ai_disclosure_allowed": (p.privacy_tier == PrivacyClassification.PUBLIC_APPROVED)
            }
        )
        for p in base.projects
    ]
    skills = [
        s.model_copy(
            update={
                "ai_disclosure_allowed": (s.privacy_tier == PrivacyClassification.PUBLIC_APPROVED)
            }
        )
        for s in base.skills
    ]
    evidence = [
        e.model_copy(
            update={
                "ai_disclosure_allowed": (
                    e.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                    and e.id == "ev_synth_01"
                ),
                "manifest_facts": (
                    {"language": "Python", "test_status": "passing"}
                    if e.id == "ev_synth_01"
                    else e.manifest_facts
                ),
            }
        )
        for e in base.evidence
    ]

    certs = list(base.certifications)
    if include_disclosable_cert:
        ev_cert_pub = EvidenceRecord(
            id="ev_synth_cert_issuer",
            source_type=EvidenceSourceType.CREDENTIAL_ISSUER,
            stable_source_id="issuer:synthetic-guild:cred-01",
            source_digest="sha256:" + ("c" * 64),
            observed_at=ts,
            extraction_method="issuer_api",
            verification_state=VerificationState.ISSUER_VERIFIED,
            contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            ai_disclosure_allowed=True,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        )
        evidence.append(ev_cert_pub)
        certs.append(
            CertificationRecord(
                id="cert_synth_pub_01",
                privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
                ai_disclosure_allowed=True,
                provenance=ProvenanceSource.OWNER_MANUAL,
                created_at=ts,
                updated_at=ts,
                title="Synthetic Cloud Systems Credential",
                issuer="Synthetic Engineering Guild",
                issue_date=date(2026, 6, 1),
                expiry_date=date(2028, 6, 1),
                verification_state=VerificationState.ISSUER_VERIFIED,
                evidence_ids=["ev_synth_cert_issuer"],
            )
        )

    approvals: list[ApprovalRecord] = []
    for idx, p in enumerate(projects):
        if p.privacy_tier == PrivacyClassification.PUBLIC_APPROVED:
            approvals.append(
                ApprovalRecord(
                    id=f"appr_synth_proj_{idx:02d}",
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    target_id=p.id,
                    target_digest=record_content_digest(p),
                    decision="approved",
                    approved_at=ts,
                    approver="synthetic_owner",
                    privacy_tier=PrivacyClassification.PRIVATE,
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=ts,
                    updated_at=ts,
                )
            )
    for idx, s in enumerate(skills):
        if s.privacy_tier == PrivacyClassification.PUBLIC_APPROVED:
            approvals.append(
                ApprovalRecord(
                    id=f"appr_synth_skill_{idx:02d}",
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    target_id=s.id,
                    target_digest=record_content_digest(s),
                    decision="approved",
                    approved_at=ts,
                    approver="synthetic_owner",
                    privacy_tier=PrivacyClassification.PRIVATE,
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=ts,
                    updated_at=ts,
                )
            )
    for idx, c in enumerate(certs):
        if c.privacy_tier == PrivacyClassification.PUBLIC_APPROVED:
            approvals.append(
                ApprovalRecord(
                    id=f"appr_synth_cert_{idx:02d}",
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    target_id=c.id,
                    target_digest=record_content_digest(c),
                    decision="approved",
                    approved_at=ts,
                    approver="synthetic_owner",
                    privacy_tier=PrivacyClassification.PRIVATE,
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=ts,
                    updated_at=ts,
                )
            )

    candidate = base.model_copy(
        update={
            "repositories": repos,
            "projects": projects,
            "skills": skills,
            "evidence": evidence,
            "certifications": certs,
            "approvals": approvals,
        }
    )
    return KnowledgeSnapshot.model_validate(candidate.model_dump(mode="python"))
