"""Tests for privacy-first eligibility evaluation and approval enforcement (Group G, P)."""

from __future__ import annotations

from datetime import UTC, datetime

from careeros.knowledge.entities import (
    ApprovalRecord,
    ProjectRecord,
    RepositoryRecord,
    UserPreference,
)
from careeros.knowledge.enums import PrivacyClassification, ProvenanceSource, PublicationDestination
from careeros.knowledge.privacy import record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.eligibility import evaluate_project_eligibility
from careeros.ranking.models import RankingReasonCode


def _ts() -> datetime:
    return datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)


def test_group_g_p_eligibility_blocks_private_stale_archived_and_blocked_repos() -> None:
    ts = _ts()
    repo_pub = RepositoryRecord(
        id="repo_pub01",
        github_node_id="R_kgDOPub01",
        name="pub-repo",
        visibility="public",
        default_branch="main",
        last_commit_sha="a1b2c3d4e5f60718293a",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    repo_unconf = RepositoryRecord(
        id="repo_unc01",
        github_node_id="R_kgDOUnc01",
        name="unc-repo",
        visibility="public",
        default_branch="main",
        last_commit_sha="b2c3d4e5f60718293a1b",
        availability_status="unconfirmed",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj_ok = ProjectRecord(
        id="proj_elig01",
        title="Public Approved App",
        repo_ids=["repo_pub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj_priv = ProjectRecord(
        id="proj_priv01",
        title="Secret Private Canary Title",
        pinned=True,
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    proj_stale = ProjectRecord(
        id="proj_stale01",
        title="Stale Approval Project",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj_arch = ProjectRecord(
        id="proj_arch01",
        title="Archived Project",
        archived=True,
        status="archived",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj_unconf = ProjectRecord(
        id="proj_unc01",
        title="Unconfirmed Repo Project",
        repo_ids=["repo_unc01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )

    approvals = [
        ApprovalRecord(
            id="appr_ok01",
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
            target_id="proj_elig01",
            target_digest=record_content_digest(proj_ok),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_stale01",
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
            target_id="proj_stale01",
            target_digest=f"sha256:{'0' * 64}",
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
        ApprovalRecord(
            id="appr_unc01",
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
            target_id="proj_unc01",
            target_digest=record_content_digest(proj_unconf),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
    ]

    snap = KnowledgeSnapshot(
        repositories=[repo_pub, repo_unconf],
        projects=[proj_ok, proj_priv, proj_stale, proj_arch, proj_unconf],
        approvals=approvals,
    )
    pref = UserPreference(
        id="pref_elig01",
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
        excluded_ids=["proj_arch01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )

    decisions, eligible = evaluate_project_eligibility(
        snap,
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        user_preference=pref,
        blocked_repository_node_ids=frozenset({"R_kgDOBlocked"}),
    )
    assert [p.id for p in eligible] == ["proj_elig01"]
    dec_by_id = {d.project_id: d for d in decisions}
    assert dec_by_id["proj_elig01"].public_title == "Public Approved App"
    assert dec_by_id["proj_priv01"].eligible is False
    assert dec_by_id["proj_priv01"].public_title is None
    assert RankingReasonCode.BLOCKED_PRIVACY in dec_by_id["proj_priv01"].reason_codes
    assert RankingReasonCode.STALE_APPROVAL in dec_by_id["proj_stale01"].reason_codes
    assert RankingReasonCode.ARCHIVED_PROJECT in dec_by_id["proj_arch01"].reason_codes
    assert RankingReasonCode.EXCLUDED_BY_OWNER in dec_by_id["proj_arch01"].reason_codes
    assert RankingReasonCode.MISSING_OR_BLOCKED_REPO in dec_by_id["proj_unc01"].reason_codes

    # Canary check: private title never appears in serialized eligibility decisions
    serialized = "".join(d.model_dump_json() for d in decisions)
    assert "Secret Private Canary Title" not in serialized

    # Destination isolation: PUBLIC_CV has no approval even though PUBLIC_PORTFOLIO does
    _, eligible_cv = evaluate_project_eligibility(
        snap, destination=PublicationDestination.PUBLIC_CV, user_preference=pref
    )
    assert eligible_cv == []
