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


def test_r005_r008_provenance_readme_multirepo_and_invalid_metadata() -> None:
    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    repo_a = RepositoryRecord(
        id="repo_multi01",
        github_node_id="R_kgDOMulti01",
        name="multi-a",
        visibility="public",
        default_branch="main",
        last_commit_sha="aaaa1111bbbb2222cccc",
        fork=True,
        languages={"Python": 5000},
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    repo_b = repo_a.model_copy(
        update={
            "id": "repo_multi02",
            "github_node_id": "R_kgDOMulti02",
            "name": "multi-b",
            "last_commit_sha": "dddd3333eeee4444ffff",
        }
    )
    repo_other = repo_a.model_copy(
        update={
            "id": "repo_other01",
            "github_node_id": "R_kgDOOther01",
            "name": "other-repo",
            "fork": False,
        }
    )
    ev_a = EvidenceRecord(
        id="ev_multia01",
        source_type=EvidenceSourceType.REPOSITORY_FILE,
        stable_source_id="R_kgDOMulti01",
        source_digest=_dig("multia"),
        source_commit_sha="aaaa1111bbbb2222cccc",
        source_path="README.md",
        excerpt="telemetry pipeline distributed async metrics",
        observed_at=ts,
        extraction_method="static_ast",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        manifest_facts={
            "owner_commits": "80",
            "total_commits": "100",
            "original_diff_pct": "40",
            "commit_span_days": "not-an-int",
        },
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    ev_b = ev_a.model_copy(
        update={
            "id": "ev_multib01",
            "source_type": EvidenceSourceType.GITHUB_REPOSITORY,
            "stable_source_id": "R_kgDOMulti02",
            "source_digest": _dig("multib"),
            "source_commit_sha": "dddd3333eeee4444ffff",
            "source_path": "notes.txt",
            "excerpt": "arbitrary excerpt should not become readme tokens",
            "manifest_facts": {
                "owner_commits": "20",
                "total_commits": "100",
                "original_diff_pct": "15",
                "commit_span_days": "-5",
            },
        }
    )
    ev_stale_sha = ev_a.model_copy(
        update={
            "id": "ev_stalesha1",
            "source_digest": _dig("stalesha"),
            "source_commit_sha": "deadbeef1234",
        }
    )
    ev_other = ev_a.model_copy(
        update={
            "id": "ev_other001",
            "stable_source_id": "R_kgDOOther01",
            "source_digest": _dig("other"),
            "source_commit_sha": None,
        }
    )
    proj = ProjectRecord(
        id="proj_multi01",
        title="Multi Repo Project",
        repo_ids=["repo_multi01", "repo_multi02"],
        skill_ids=["skill_shared01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    # Shared skill backed ONLY by another project's repo must NOT leak into proj_multi01
    shared_skill = SkillRecord(
        id="skill_shared01",
        name="Rust",
        category="language",
        evidence_ids=["ev_other001"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    snap = KnowledgeSnapshot(
        repositories=[repo_a, repo_b, repo_other],
        projects=[proj],
        skills=[shared_skill],
        evidence=[ev_a, ev_b, ev_stale_sha, ev_other],
    )
    fv = extract_project_features(proj, snap, evaluation_time=ts)
    # Multi-repo aggregation: (80+20)/(100+100) = 50%, NOT max(80, 20)
    assert fv.has_individual_attribution is True
    assert fv.individual_commit_share_pct == 50
    # Conservative min fork diff: min(40, 15) = 15
    assert fv.original_diff_pct == 15
    # Shared skill from other repo excluded; stale commit SHA excluded
    assert fv.skills == []
    assert "ev_stalesha1" not in fv.evidence_ids
    # Only README.md excerpt tokenized, not notes.txt arbitrary excerpt
    assert "telemetry" in fv.readme_tokens
    assert "arbitrary" not in fv.readme_tokens
    assert fv.commit_span_days is None

    # Incomplete multi-repo (missing repo_b commit counts) -> conservative unknown
    snap_incomplete = snap.model_copy(
        update={
            "evidence": [ev_a],
        }
    )
    fv_inc = extract_project_features(proj, snap_incomplete, evaluation_time=ts)
    assert fv_inc.has_individual_attribution is False
    assert fv_inc.individual_commit_share_pct is None
    assert fv_inc.original_diff_pct is None
