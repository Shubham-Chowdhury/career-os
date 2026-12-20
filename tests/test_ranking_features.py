"""Tests for evidence-backed feature extraction and provenance filtering (Groups C, F)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

from careeros.knowledge.entities import (
    EvidenceRecord,
    PersonalProfile,
    ProjectFeature,
    ProjectRecord,
    RepositoryRecord,
    SkillRecord,
)
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.features import extract_project_features


def _dig(label: str) -> str:
    return f"sha256:{hashlib.sha256(label.encode('utf-8')).hexdigest()}"


def test_group_c_f_feature_extraction_filters_stale_revoked_and_team_scope() -> None:
    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    future_ts = ts + timedelta(days=5)
    repo = RepositoryRecord(
        id="repo_feat01",
        github_node_id="R_kgDOFeat01",
        name="feat-repo",
        visibility="public",
        default_branch="main",
        languages={"Python": 9000, "Shell": 500},
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    ev_valid = EvidenceRecord(
        id="ev_valid01",
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="R_kgDOFeat01",
        source_digest=_dig("valid01"),
        observed_at=ts,
        extraction_method="static_ast",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        contribution_scope=ContributionScope.PROJECT_IMPLEMENTATION,
        manifest_facts={
            "structural_signals": "multi_module,db_or_api",
            "quality_configs": "linter,type_checker",
            "has_tests": "true",
            "has_ci": "true",
            "has_readme": "true",
            "readme_sections": "overview,setup",
            "owner_commit_share_pct": "90",
        },
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    # Duplicate digest should not inflate, revoked/future/extracted should be ignored
    ev_dup = ev_valid.model_copy(update={"id": "ev_dup001"})
    ev_revoked = ev_valid.model_copy(
        update={
            "id": "ev_rev001",
            "source_digest": _dig("revoked"),
            "verification_state": VerificationState.REVOKED,
            "contribution_scope": ContributionScope.INDIVIDUAL_CONTRIBUTION,
        }
    )
    ev_future = ev_valid.model_copy(
        update={
            "id": "ev_fut001",
            "source_digest": _dig("future"),
            "observed_at": future_ts,
            "contribution_scope": ContributionScope.INDIVIDUAL_CONTRIBUTION,
        }
    )
    proj = ProjectRecord(
        id="proj_feat01",
        title="Feature Test Project",
        repo_ids=["repo_feat01"],
        skill_ids=["skill_py01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    feat = ProjectFeature(
        id="feat_sig01",
        project_id="proj_feat01",
        name="API Handler",
        evidence_ids=["ev_valid01"],
        complexity_signal="async_concurrency",
        verified=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    skill = SkillRecord(
        id="skill_py01",
        name="Python",
        category="language",
        evidence_ids=["ev_valid01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    prof = PersonalProfile(
        id="prof_feat01",
        full_name="Alex Synthetic",
        headline="Engineer",
        career_goals=["Python Backend"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    snap = KnowledgeSnapshot(
        profiles=[prof],
        repositories=[repo],
        projects=[proj],
        project_features=[feat],
        skills=[skill],
        evidence=[ev_valid, ev_dup, ev_revoked, ev_future],
    )

    fv = extract_project_features(proj, snap, evaluation_time=ts)
    assert fv.primary_stack == "python"
    assert fv.evidence_ids == ["ev_valid01"] or fv.evidence_ids == ["ev_dup001"]
    assert len(fv.evidence_ids) == 1
    assert "async_concurrency" in fv.structural_signals
    assert fv.has_tests is True
    assert fv.has_ci is True
    # PROJECT_IMPLEMENTATION must NOT be treated as individual attribution
    assert fv.has_individual_attribution is False
    assert fv.individual_commit_share_pct is None
    assert "individual_contribution_attribution" in fv.missing_signals
