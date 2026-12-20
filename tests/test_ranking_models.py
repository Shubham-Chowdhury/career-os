"""Tests for ranking policy, weight validation, and schema bounds (Groups A, B, E, T)."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal

import pytest
from pydantic import ValidationError

from careeros.knowledge.entities import UserPreference
from careeros.knowledge.enums import PrivacyClassification, ProvenanceSource
from careeros.ranking.models import (
    DEFAULT_SCORING_WEIGHTS,
    DimensionAssessment,
    EvidenceConfidence,
    ProjectScore,
    RankingPolicy,
    ScoringDimension,
    ScoringWeights,
)


def test_group_a_b_default_and_custom_weights_validation() -> None:
    sw = ScoringWeights()
    assert sum(sw.weights.values()) == 100
    assert sw.weights[ScoringDimension.TECHNICAL_COMPLEXITY] == 18
    assert sw.weights[ScoringDimension.CAREER_RELEVANCE] == 18
    assert sw.weights[ScoringDimension.ENGINEERING_QUALITY] == 15
    assert sw.weights[ScoringDimension.USEFULNESS] == 12
    assert sw.weights[ScoringDimension.ORIGINALITY] == 10
    assert sw.weights[ScoringDimension.MATURITY] == 10
    assert sw.weights[ScoringDimension.INDIVIDUAL_CONTRIBUTION] == 7
    assert sw.weights[ScoringDimension.TESTING_AND_DEPLOYMENT] == 5
    assert sw.weights[ScoringDimension.DOCUMENTATION] == 5

    custom = dict(DEFAULT_SCORING_WEIGHTS)
    custom[ScoringDimension.TECHNICAL_COMPLEXITY] = 20
    custom[ScoringDimension.DOCUMENTATION] = 3
    sw_custom = ScoringWeights(weights=custom)
    assert sum(sw_custom.as_int_map().values()) == 100

    # UserPreference conversion
    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    pref = UserPreference(
        id="pref_valid01",
        scoring_weights={k.value: v for k, v in custom.items()},
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    assert ScoringWeights.from_user_preference(pref).as_int_map() == custom

    # Reject bad weight sums, missing dims, extra dims, booleans, negative weights
    bad_missing = {k.value: v for k, v in DEFAULT_SCORING_WEIGHTS.items()}
    del bad_missing["documentation"]
    bad_missing["technical_complexity"] = 23
    with pytest.raises(ValidationError):
        ScoringWeights.model_validate({"weights": bad_missing})

    bad_extra = {k.value: v for k, v in DEFAULT_SCORING_WEIGHTS.items()}
    bad_extra["unknown_dim"] = 0
    with pytest.raises(ValidationError):
        ScoringWeights.model_validate({"weights": bad_extra})

    bad_bool: dict[ScoringDimension, object] = {
        key: value for key, value in DEFAULT_SCORING_WEIGHTS.items()
    }
    bad_bool[ScoringDimension.DOCUMENTATION] = True
    with pytest.raises(ValidationError):
        ScoringWeights.model_validate({"weights": bad_bool})

    bad_sum = dict(DEFAULT_SCORING_WEIGHTS)
    bad_sum[ScoringDimension.DOCUMENTATION] = 6
    with pytest.raises(ValidationError):
        ScoringWeights(weights=bad_sum)

    bad_neg = dict(DEFAULT_SCORING_WEIGHTS)
    bad_neg[ScoringDimension.DOCUMENTATION] = -1
    bad_neg[ScoringDimension.TECHNICAL_COMPLEXITY] = 24
    with pytest.raises(ValidationError):
        ScoringWeights(weights=bad_neg)


def test_group_e_t_policy_bounds_and_non_finite_rejection() -> None:
    pol = RankingPolicy()
    assert pol.featured_limit == 4
    assert pol.replacement_threshold_pp == Decimal("5.00")
    assert pol.replacement_threshold_bp == 500
    assert pol.diversity_max_per_stack == 2
    assert pol.duplicate_similarity_threshold == 0.85
    assert pol.policy_digest().startswith("sha256:")

    bad_thresholds: list[object] = [True, float("nan"), float("inf"), -0.1, 100.1, "not-a-num"]
    for bad_thresh in bad_thresholds:
        with pytest.raises(ValidationError):
            RankingPolicy.model_validate({"replacement_threshold_pp": bad_thresh})

    for bad_sim in [float("nan"), float("inf"), 0.0, 1.5]:
        with pytest.raises(ValidationError):
            RankingPolicy(duplicate_similarity_threshold=bad_sim)

    for bad_limit in [0, 21]:
        with pytest.raises(ValidationError):
            RankingPolicy(featured_limit=bad_limit)

    # ProjectScore dimension invariants
    dims = [
        DimensionAssessment(
            dimension=d,
            normalised_score=50,
            weight=w,
            weighted_contribution_bp=50 * w,
            weighted_contribution=(50 * w) / 100.0,
            confidence=EvidenceConfidence.PARTIAL,
            reason_code="TEST",
        )
        for d, w in DEFAULT_SCORING_WEIGHTS.items()
    ]
    ps = ProjectScore(
        project_id="proj_test01",
        total_score_bp=5000,
        total_score=50.0,
        career_relevance_score=50,
        dimensions=dims,
        evidence_completeness=0.5,
    )
    assert ps.total_score == 50.0

    with pytest.raises(ValidationError):
        ProjectScore(
            project_id="proj_test01",
            total_score_bp=4999,
            total_score=49.99,
            career_relevance_score=50,
            dimensions=dims,
            evidence_completeness=0.5,
        )
