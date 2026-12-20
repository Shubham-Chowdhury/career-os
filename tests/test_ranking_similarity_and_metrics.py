"""Tests for README similarity, duplicate detection, and ranking metrics (Groups J, Q)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from careeros.errors import InputValidationError
from careeros.ranking.metrics import compute_ndcg_at_k, compute_replacement_churn
from careeros.ranking.models import ProjectFeatureVector
from careeros.ranking.similarity import assess_project_duplicates, compute_readme_jaccard


def test_group_j_readme_similarity_and_stack_non_equivalence() -> None:
    tokens_a = ["telemetry", "pipeline", "python", "metrics", "async", "ingest", "logs"]
    tokens_b = ["telemetry", "pipeline", "python", "metrics", "async", "ingest", "logs"]
    assert compute_readme_jaccard(tokens_a, tokens_b) == 1.0
    assert compute_readme_jaccard([], tokens_a) == 0.0

    # Two different projects sharing only "python" are NOT duplicates
    assert (
        compute_readme_jaccard(["python", "cli", "parser"], ["python", "web", "dashboard"]) < 0.85
    )

    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    vecs = {
        "proj_a001": ProjectFeatureVector(
            project_id="proj_a001",
            updated_at=ts,
            primary_stack="python",
            readme_tokens=tokens_a,
            evidence_completeness=1.0,
        ),
        "proj_b001": ProjectFeatureVector(
            project_id="proj_b001",
            updated_at=ts,
            primary_stack="python",
            readme_tokens=tokens_b,
            evidence_completeness=1.0,
        ),
    }
    assessments, suppressed = assess_project_duplicates(
        ["proj_a001", "proj_b001"], vecs, similarity_threshold=0.85
    )
    assert suppressed == {"proj_b001"}
    assert assessments[0].basis == "readme_tokens"
    assert assessments[0].is_duplicate is True


def test_group_q_ndcg_at_4_and_replacement_churn() -> None:
    assert compute_ndcg_at_k([], {"proj_a001": 3.0}) == 0.0
    assert compute_ndcg_at_k(["proj_a001"], {}) == 0.0
    assert (
        compute_ndcg_at_k(["proj_a001", "proj_b001"], {"proj_a001": 3.0, "proj_b001": 2.0}) == 1.0
    )
    assert compute_ndcg_at_k(["proj_a001"], {"proj_a001": 0.0}) == 0.0

    # Suboptimal order gives < 1.0
    sub_ndcg = compute_ndcg_at_k(
        ["proj_b001", "proj_a001"],
        {"proj_a001": 3.0, "proj_b001": 1.0},
        k=4,
    )
    assert 0.0 < sub_ndcg < 1.0

    # Tied labels
    tied = compute_ndcg_at_k(
        ["proj_b001", "proj_a001"],
        {"proj_a001": 2.0, "proj_b001": 2.0},
        k=2,
    )
    assert tied == 1.0

    for bad_args in [
        (["proj_a001", "proj_a001"], {"proj_a001": 1.0}, 4),
        (["proj_a001"], {"proj_a001": -1.0}, 4),
        (["proj_a001"], {"proj_a001": float("nan")}, 4),
        (["proj_a001"], {"proj_a001": 1.0}, 0),
    ]:
        with pytest.raises(InputValidationError):
            compute_ndcg_at_k(bad_args[0], bad_args[1], k=bad_args[2])

    assert compute_replacement_churn([], ["proj_a001"]) == 0.0
    assert compute_replacement_churn(["proj_a001", "proj_b001"], ["proj_a001", "proj_b001"]) == 0.0
    assert compute_replacement_churn(["proj_a001", "proj_b001"], ["proj_a001", "proj_c001"]) == 0.5
