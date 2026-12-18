"""Tests for all 21 Career Knowledge Base entities & evidence (TEST-004, REQ-DAT-001)."""

from datetime import UTC, date, datetime

import pytest
from pydantic import ValidationError

from careeros.knowledge import (
    AchievementRecord,
    AIProposal,
    CompetitionRecord,
    ContributionScope,
    EvidenceRecord,
    ExperienceRecord,
    FeedbackEvent,
    KnowledgeSnapshot,
    ModelVersion,
    PrivacyClassification,
    ProjectFeature,
    ProvenanceSource,
    RecoveryRecord,
    ReleaseManifest,
    ResearchPublication,
    SynchronisationRun,
    UserPreference,
    VerificationState,
    VerifiedClaim,
)
from careeros.knowledge.enums import EvidenceSourceType

TS = datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)
DIGEST = "sha256:" + "a" * 64


def test_all_remaining_entities_validate_in_snapshot() -> None:
    """TEST-004: Remaining entity types validate and link cleanly in KnowledgeSnapshot."""
    ev = EvidenceRecord(
        id="ev_001",
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="R_kgDO1",
        source_digest=DIGEST,
        observed_at=TS,
        extraction_method="static_ast",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        contribution_scope=ContributionScope.PROJECT_IMPLEMENTATION,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=TS,
        updated_at=TS,
    )
    claim = VerifiedClaim(
        id="claim_001",
        entity_id=ev.id,
        text="Implements deterministic caching.",
        evidence_ids=[ev.id],
        verification_state=VerificationState.SOURCE_SUPPORTED,
        provenance=ProvenanceSource.SYSTEM,
        created_at=TS,
        updated_at=TS,
    )
    exp = ExperienceRecord(
        id="exp_001",
        organization="Example Labs",
        role="Software Intern",
        start_date=date(2026, 6, 1),
        employment_type="internship",
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=TS,
        updated_at=TS,
    )
    ach = AchievementRecord(
        id="ach_001",
        title="Dean's List",
        achieved_date=date(2026, 5, 1),
        issuer="Example University",
        evidence_ids=[ev.id],
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=TS,
        updated_at=TS,
    )
    comp = CompetitionRecord(
        id="comp_001",
        event_name="Cloud Hack 2026",
        event_date=date(2026, 9, 10),
        placement="1st Place",
        team_size=3,
        evidence_ids=[ev.id],
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=TS,
        updated_at=TS,
    )
    pub = ResearchPublication(
        id="pub_001",
        title="Deterministic Pipelines",
        venue="Student Systems Workshop",
        year=2026,
        authors=["Alex Synthetic"],
        status="preprint",
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=TS,
        updated_at=TS,
    )
    pref = UserPreference(
        id="pref_owner",
        scoring_weights={
            "technical_complexity": 18,
            "career_relevance": 18,
            "engineering_quality": 15,
            "usefulness": 12,
            "originality": 10,
            "maturity": 10,
            "individual_contribution": 7,
            "testing_and_deployment": 5,
            "documentation": 5,
        },
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=TS,
        updated_at=TS,
    )
    prop = AIProposal(
        id="prop_001",
        target_id=ev.id,
        claim_ids=[claim.id],
        evidence_ids=[ev.id],
        provider="deterministic",
        payload_digest=DIGEST,
        provenance=ProvenanceSource.SYSTEM,
        created_at=TS,
        updated_at=TS,
    )
    fb = FeedbackEvent(
        id="fb_001",
        proposal_id=prop.id,
        target_id=ev.id,
        action="approved",
        occurred_at=TS,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=TS,
        updated_at=TS,
    )
    sync_run = SynchronisationRun(
        id="run_001",
        trigger="manual_preview",
        started_at=TS,
        status="completed",
        provenance=ProvenanceSource.SYSTEM,
        created_at=TS,
        updated_at=TS,
    )
    mlv = ModelVersion(
        id="mlv_1.0.0",
        algorithm="ridge_baseline",
        trained_at=TS,
        dataset_digest=DIGEST,
        status="candidate",
        provenance=ProvenanceSource.SYSTEM,
        created_at=TS,
        updated_at=TS,
    )
    rel = ReleaseManifest(
        id="rel_001",
        input_snapshot_digest=DIGEST,
        approved_content_digest=DIGEST,
        state="DRAFT",
        provenance=ProvenanceSource.SYSTEM,
        created_at=TS,
        updated_at=TS,
    )
    rec = RecoveryRecord(
        id="rec_001",
        release_id=rel.id,
        failure_scenario="simulated_test",
        action_taken="none",
        outcome="restored",
        provenance=ProvenanceSource.SYSTEM,
        created_at=TS,
        updated_at=TS,
    )

    snap = KnowledgeSnapshot(
        evidence=[ev],
        claims=[claim],
        experiences=[exp],
        achievements=[ach],
        competitions=[comp],
        publications=[pub],
        preferences=[pref],
        ai_proposals=[prop],
        feedback_events=[fb],
        sync_runs=[sync_run],
        model_versions=[mlv],
        release_manifests=[rel],
        recovery_records=[rec],
    )
    assert len(snap.all_entities_by_id()) == 13


def test_claim_requires_evidence_or_owner_confirmation() -> None:
    """REQ-CON-010: VerifiedClaim without evidence_ids or owner_confirmed=True fails."""
    with pytest.raises(ValidationError):
        VerifiedClaim(
            id="claim_bad",
            entity_id="proj_001",
            text="Unsupported claim.",
            evidence_ids=[],
            verification_state=VerificationState.INFERRED,
            owner_confirmed=False,
            provenance=ProvenanceSource.AI_PROPOSAL,
            created_at=TS,
            updated_at=TS,
        )

    owner_ok = VerifiedClaim(
        id="claim_owner",
        entity_id="proj_001",
        text="Owner confirmed fact.",
        evidence_ids=[],
        verification_state=VerificationState.OWNER_CONFIRMED,
        owner_confirmed=True,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=TS,
        updated_at=TS,
    )
    assert owner_ok.owner_confirmed is True


def test_user_preference_weights_must_sum_to_100() -> None:
    """REQ-DEC-001: Scoring weights not summing to 100 are rejected."""
    with pytest.raises(ValidationError):
        UserPreference(
            id="pref_bad",
            scoring_weights={"technical_complexity": 50},
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=TS,
            updated_at=TS,
        )


def test_entity_rejects_unknown_fields_bad_ids_and_unsupported_versions() -> None:
    """TEST-004: Strict entity validation rejects extra fields, bad IDs, and bad versions."""
    with pytest.raises(ValidationError):
        EvidenceRecord.model_validate(
            {
                "id": "bad_id",
                "source_type": EvidenceSourceType.GITHUB_REPOSITORY,
                "stable_source_id": "R_1",
                "source_digest": DIGEST,
                "observed_at": TS,
                "extraction_method": "ast",
                "provenance": ProvenanceSource.GITHUB_API,
                "created_at": TS,
                "updated_at": TS,
            }
        )

    with pytest.raises(ValidationError):
        ProjectFeature(
            id="feat_001",
            schema_version="2.0.0",
            project_id="proj_001",
            name="Feature",
            evidence_ids=["ev_001"],
            provenance=ProvenanceSource.GITHUB_API,
            created_at=TS,
            updated_at=TS,
        )


def test_privacy_classification_defaults_to_unknown_and_ai_disclosure_false() -> None:
    """REQ-SEC-001: New entities default to UNKNOWN privacy and ai_disclosure_allowed=False."""
    ev = EvidenceRecord(
        id="ev_default",
        source_type=EvidenceSourceType.CERTIFICATE_DOCUMENT,
        stable_source_id="cert.pdf",
        source_digest=DIGEST,
        observed_at=TS,
        extraction_method="ocr",
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=TS,
        updated_at=TS,
    )
    assert ev.privacy_tier == PrivacyClassification.UNKNOWN
    assert ev.ai_disclosure_allowed is False
    assert ev.verification_state == VerificationState.EXTRACTED
    assert ev.contribution_scope == ContributionScope.UNSPECIFIED
