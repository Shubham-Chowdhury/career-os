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


def test_r012_r013_and_features_coverage_branches() -> None:
    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    repo = RepositoryRecord(
        id="repo_cov01",
        github_node_id="R_kgDOCov01",
        name="cov-repo",
        visibility="public",
        default_branch="main",
        last_commit_sha="aaaa1111bbbb2222cccc",
        languages={},
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj = ProjectRecord(
        id="proj_cov01",
        title="Coverage Project",
        repo_ids=["repo_cov01"],
        skill_ids=["skill_cov01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    # Contradictory duplicate digest beyond max_evidence_per_project=1 must still be excluded
    ev_01 = EvidenceRecord(
        id="ev_cov01",
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="R_kgDOCov01",
        source_digest=_dig("cov01"),
        observed_at=ts,
        extraction_method="static_ast",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        release_tag="v1.0.0",
        manifest_facts={
            "test_status": "failed",
            "original_diff_pct": "90",
            "owner_commits": "10",
            "total_commits": "20",
        },
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    ev_02_ok = ev_01.model_copy(
        update={
            "id": "ev_cov02",
            "source_digest": _dig("cov02"),
            "release_tag": None,
            "manifest_facts": {
                "test_status": "unknown_status",
                "owner_commits": "10",
                "total_commits": "20",
            },
        }
    )
    ev_03_conflict_beyond_cap = ev_01.model_copy(
        update={
            "id": "ev_cov03",
            "contribution_scope": ContributionScope.PROJECT_IMPLEMENTATION,
        }
    )
    ev_archived = ev_01.model_copy(
        update={"id": "ev_arch01", "source_digest": _dig("arch"), "archived": True}
    )
    ev_private = ev_01.model_copy(
        update={
            "id": "ev_priv01",
            "source_digest": _dig("priv"),
            "privacy_tier": PrivacyClassification.PRIVATE,
        }
    )
    ev_proj_level = ev_02_ok.model_copy(
        update={
            "id": "ev_proj01",
            "stable_source_id": "proj_cov01",
            "source_digest": _dig("projlvl"),
            "manifest_facts": {"owner_commits": "50", "total_commits": "100"},
        }
    )
    skill = SkillRecord(
        id="skill_cov01",
        name="Go",
        category="language",
        evidence_ids=["ev_cov02"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    snap_conflict = KnowledgeSnapshot(
        repositories=[repo],
        projects=[proj],
        skills=[skill],
        evidence=[ev_01, ev_02_ok, ev_03_conflict_beyond_cap, ev_archived, ev_private],
    )
    # Conflict between ev_cov01 and ev_cov03 excludes ev_cov01 even with max_evidence=1
    fv_c = extract_project_features(
        proj, snap_conflict, max_evidence_per_project=1, evaluation_time=ts
    )
    assert "ev_cov01" not in fv_c.evidence_ids
    assert fv_c.primary_stack == "go"
    assert fv_c.has_tests is False  # unknown_status does not establish tests

    # test_status="failed" sets has_tests=True without quality_checks_verified=True;
    # non-fork original_diff_pct and release_tag are captured
    proj_noskill = proj.model_copy(update={"skill_ids": []})
    snap_ok = KnowledgeSnapshot(
        repositories=[repo],
        projects=[proj_noskill],
        evidence=[ev_01],
    )
    fv_ok = extract_project_features(proj_noskill, snap_ok, evaluation_time=ts)
    assert fv_ok.has_tests is True
    assert fv_ok.quality_checks_verified is False
    assert fv_ok.has_releases is True
    assert fv_ok.original_diff_pct == 90
    assert fv_ok.individual_commit_share_pct == 50

    # Conflicting commit counts for same repo -> unknown attribution
    ev_conf_commits = ev_02_ok.model_copy(
        update={
            "id": "ev_cov04",
            "source_digest": _dig("cov04"),
            "manifest_facts": {"owner_commits": "15", "total_commits": "20"},
        }
    )
    snap_conf_c = KnowledgeSnapshot(
        repositories=[repo],
        projects=[proj_noskill],
        evidence=[ev_01, ev_conf_commits],
    )
    fv_cc = extract_project_features(proj_noskill, snap_conf_c, evaluation_time=ts)
    assert fv_cc.has_individual_attribution is False
    assert fv_cc.individual_commit_share_pct is None

    # Project-level source cannot substitute for missing repo-level commit count
    snap_proj_only = KnowledgeSnapshot(
        repositories=[repo],
        projects=[proj_noskill],
        evidence=[ev_proj_level],
    )
    fv_po = extract_project_features(proj_noskill, snap_proj_only, evaluation_time=ts)
    assert fv_po.has_individual_attribution is False
