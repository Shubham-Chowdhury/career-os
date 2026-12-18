"""Tests for privacy projection and approval enforcement (TEST-007, TEST-008, REQ-SEC-001)."""

from datetime import UTC, datetime

import pytest

from careeros.errors import PrivacyViolationError
from careeros.knowledge import (
    ApprovalRecord,
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
    project_public_knowledge,
)
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.privacy import record_content_digest

TS = datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)


def test_public_projection_excludes_private_confidential_restricted_and_unknown() -> None:
    """TEST-008: Confidential projects, contact info, and academic IDs never leak."""
    snap = build_synthetic_demo_snapshot()
    proj = project_public_knowledge(snap, destination=PublicationDestination.PUBLIC_PORTFOLIO)
    dumped = proj.model_dump_json()

    assert [p.id for p in proj.projects] == ["proj_telemetry"]
    assert "proj_internal_grades" not in dumped
    assert "internal-grade-tracker" not in dumped
    assert "alex.synth@example.invalid" not in dumped
    assert "+00-000-000-0000" not in dumped
    assert "SYNTH-STU-999" not in dumped
    assert "SYNTH-CRED-001" not in dumped
    assert "9.1" not in dumped


def test_public_approval_is_destination_scoped_and_does_not_grant_ai_disclosure() -> None:
    """REQ-SEC-001: PUBLIC_CV approval does not authorise PUBLIC_PORTFOLIO."""
    snap = build_synthetic_demo_snapshot()
    assert snap.profiles[0].privacy_tier == PrivacyClassification.PUBLIC_APPROVED
    assert snap.profiles[0].ai_disclosure_allowed is False

    cv_only_approvals = [
        ApprovalRecord(
            id=a.id,
            destination=PublicationDestination.PUBLIC_CV,
            target_id=a.target_id,
            target_digest=a.target_digest,
            decision=a.decision,
            approved_at=a.approved_at,
            approver=a.approver,
            privacy_tier=a.privacy_tier,
            provenance=a.provenance,
            created_at=a.created_at,
            updated_at=a.updated_at,
        )
        for a in snap.approvals
    ]
    snap_cv_only = snap.model_copy(update={"approvals": cv_only_approvals})
    portfolio_proj = project_public_knowledge(
        snap_cv_only, destination=PublicationDestination.PUBLIC_PORTFOLIO
    )
    assert portfolio_proj.projects == []
    assert portfolio_proj.headline is None


def test_stale_approval_invalidated_when_record_modified() -> None:
    """REQ-CON-009: Modifying a record invalidates its prior digest-bound approval."""
    snap = build_synthetic_demo_snapshot()
    modified_projects = [
        p.model_copy(update={"summary": "Updated summary after approval."})
        if p.id == "proj_telemetry"
        else p
        for p in snap.projects
    ]
    modified = snap.model_copy(update={"projects": modified_projects})
    proj = project_public_knowledge(modified, destination=PublicationDestination.PUBLIC_PORTFOLIO)
    assert proj.projects == []


def test_unresolved_privacy_conflict_raises_privacy_violation() -> None:
    """REQ-SEC-001: PUBLIC_APPROVED + excluded or DISPUTED claim raises PrivacyViolationError."""
    snap = build_synthetic_demo_snapshot()
    conflicting_projects = [
        p.model_copy(update={"excluded": True}) if p.id == "proj_telemetry" else p
        for p in snap.projects
    ]
    with pytest.raises(PrivacyViolationError):
        project_public_knowledge(snap.model_copy(update={"projects": conflicting_projects}))

    disputed_claims = [
        c.model_copy(update={"verification_state": VerificationState.DISPUTED}) for c in snap.claims
    ]
    with pytest.raises(PrivacyViolationError):
        project_public_knowledge(snap.model_copy(update={"claims": disputed_claims}))


def test_synthetic_privacy_canary_excluded_from_public_projection() -> None:
    """REQ-NFR-002: Canary secret on UNKNOWN/PRIVATE record never leaks into public output."""
    snap = build_synthetic_demo_snapshot()
    canary = "CANARY_KB_SECRET_777"
    updated_projects = [
        p.model_copy(
            update={
                "privacy_tier": PrivacyClassification.UNKNOWN,
                "summary": canary,
            }
        )
        if p.id == "proj_internal_grades"
        else p
        for p in snap.projects
    ]
    proj = project_public_knowledge(snap.model_copy(update={"projects": updated_projects}))
    assert canary not in proj.model_dump_json()
    assert record_content_digest(snap.projects[0]).startswith("sha256:")


def test_repository_visibility_downgrade_suppresses_linked_public_claims() -> None:
    snap = build_synthetic_demo_snapshot()
    private = snap.repositories[0].model_copy(update={"visibility": "private"})
    updated = snap.model_copy(update={"repositories": [private, snap.repositories[1]]})
    result = project_public_knowledge(updated)
    assert result.projects == []
    assert result.claims == []
    assert result.skills == []


def test_unconfirmed_repository_blocks_projection_before_snapshot_update() -> None:
    snap = build_synthetic_demo_snapshot()
    blocked = frozenset({snap.repositories[0].github_node_id})
    result = project_public_knowledge(snap, blocked_repository_node_ids=blocked)
    assert result.projects == []
    assert result.claims == []
    assert result.skills == []
    assert result.headline is not None
