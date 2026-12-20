"""Tests for nine-dimensional scoring, caps, and unknown-evidence rules (Groups C, D)."""

from __future__ import annotations

from datetime import UTC, datetime

from careeros.ranking.models import (
    EvidenceConfidence,
    ProjectFeatureVector,
    RankingPolicy,
    ScoringDimension,
)
from careeros.ranking.scoring import score_project


def _empty_fv(pid: str = "proj_empty01") -> ProjectFeatureVector:
    return ProjectFeatureVector(
        project_id=pid,
        updated_at=datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC),
        evidence_completeness=0.0,
    )


def test_group_c_d_unknown_evidence_and_all_nine_dimensions() -> None:
    pol = RankingPolicy()
    score_empty = score_project(_empty_fv(), pol)
    dim_map = {d.dimension: d for d in score_empty.dimensions}

    # Unknown evidence rules:
    assert dim_map[ScoringDimension.TECHNICAL_COMPLEXITY].normalised_score == 0
    assert dim_map[ScoringDimension.CAREER_RELEVANCE].normalised_score == 50
    assert dim_map[ScoringDimension.ENGINEERING_QUALITY].normalised_score == 25
    assert dim_map[ScoringDimension.USEFULNESS].normalised_score == 0
    assert dim_map[ScoringDimension.ORIGINALITY].normalised_score == 50
    assert dim_map[ScoringDimension.MATURITY].normalised_score == 20
    assert dim_map[ScoringDimension.INDIVIDUAL_CONTRIBUTION].normalised_score == 0
    assert dim_map[ScoringDimension.TESTING_AND_DEPLOYMENT].normalised_score == 0
    assert dim_map[ScoringDimension.DOCUMENTATION].normalised_score == 0
    for d in score_empty.dimensions:
        assert d.confidence == EvidenceConfidence.UNKNOWN
    # Exact weighted sum: (50*18 + 25*15 + 50*10 + 20*10) = 900 + 375 + 500 + 200 = 1975 bp = 19.75
    assert score_empty.total_score_bp == 1975
    assert score_empty.total_score == 19.75

    # Tutorial/fork cap <= 30, missing demo cap <= 70, missing CI cap <= 50, README sections
    fv_capped = ProjectFeatureVector(
        project_id="proj_cap01",
        updated_at=datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC),
        skills=["Python"],
        career_goals=["Python"],
        evidence_ids=["ev_cap01"],
        has_readme=True,
        readme_sections=["overview", "setup"],
        has_tests=True,
        has_ci=False,
        is_fork=True,
        original_diff_pct=15,
        commit_span_days=1,
        verified_feature_count=1,
        quality_config_signals=["linter"],
        quality_checks_verified=False,
        usefulness_signals=["cli_entrypoint"],
        has_demo_url=False,
        has_individual_attribution=True,
        individual_commit_share_pct=80,
        evidence_completeness=0.8889,
    )
    sc_cap = score_project(fv_capped, pol)
    cap_map = {d.dimension: d for d in sc_cap.dimensions}
    assert cap_map[ScoringDimension.ORIGINALITY].normalised_score <= 30
    assert "tutorial_or_fork_cap_30" in sc_cap.applied_caps
    assert cap_map[ScoringDimension.USEFULNESS].normalised_score <= 70
    assert "missing_demo_url_cap_70" in sc_cap.applied_caps
    assert cap_map[ScoringDimension.TESTING_AND_DEPLOYMENT].normalised_score == 50
    assert "missing_ci_cap_50" in sc_cap.applied_caps
    assert cap_map[ScoringDimension.MATURITY].normalised_score == 20
    assert cap_map[ScoringDimension.DOCUMENTATION].normalised_score == 50
    assert cap_map[ScoringDimension.CAREER_RELEVANCE].normalised_score == 100
    assert cap_map[ScoringDimension.INDIVIDUAL_CONTRIBUTION].normalised_score == 80


def test_scoring_all_remaining_verified_and_partial_branches() -> None:
    pol = RankingPolicy()
    fv_full = ProjectFeatureVector(
        project_id="proj_full01",
        updated_at=datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC),
        skills=["Python"],
        career_goals=["Distributed Systems"],
        evidence_ids=["ev_full01"],
        has_readme=True,
        readme_sections=["overview", "setup", "usage", "architecture"],
        has_tests=True,
        has_ci=True,
        is_fork=False,
        commit_span_days=120,
        has_releases=True,
        maintained=True,
        verified_feature_count=2,
        structural_signals=["distributed", "algorithmic"],
        quality_config_signals=["linter", "type_checker"],
        quality_checks_verified=True,
        usefulness_signals=["cli_entrypoint"],
        has_demo_url=True,
        has_individual_attribution=True,
        individual_commit_share_pct=100,
        evidence_completeness=1.0,
    )
    sc_full = score_project(fv_full, pol)
    dm = {d.dimension: d for d in sc_full.dimensions}
    assert dm[ScoringDimension.TECHNICAL_COMPLEXITY].normalised_score >= 66
    assert dm[ScoringDimension.CAREER_RELEVANCE].normalised_score == 0
    assert dm[ScoringDimension.ENGINEERING_QUALITY].normalised_score >= 65
    assert dm[ScoringDimension.USEFULNESS].normalised_score >= 80
    assert dm[ScoringDimension.ORIGINALITY].normalised_score == 100
    assert dm[ScoringDimension.MATURITY].normalised_score >= 80
    assert dm[ScoringDimension.TESTING_AND_DEPLOYMENT].normalised_score == 100
    assert dm[ScoringDimension.DOCUMENTATION].normalised_score == 100

    fv_partial = fv_full.model_copy(
        update={
            "skills": [],
            "structural_signals": [],
            "verified_feature_count": 1,
            "is_fork": True,
            "original_diff_pct": 60,
            "readme_sections": [],
            "evidence_completeness": 0.4,
        }
    )
    sc_part = score_project(fv_partial, pol)
    pm = {d.dimension: d for d in sc_part.dimensions}
    assert pm[ScoringDimension.TECHNICAL_COMPLEXITY].normalised_score == 20
    assert pm[ScoringDimension.CAREER_RELEVANCE].normalised_score == 0
    assert pm[ScoringDimension.ORIGINALITY].normalised_score == 60
    assert pm[ScoringDimension.DOCUMENTATION].normalised_score == 25
