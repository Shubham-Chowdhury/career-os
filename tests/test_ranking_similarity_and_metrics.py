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
    assessments, suppressed, exhausted = assess_project_duplicates(
        ["proj_a001", "proj_b001"], vecs, similarity_threshold=0.85
    )
    assert exhausted is False
    assert suppressed == {"proj_b001"}
    assert assessments[0].basis == "readme_tokens"
    assert assessments[0].is_duplicate is True

    # R-007: Non-transitive similarity (A suppresses B, B ~ C, A !~ C -> C NOT suppressed)
    vecs_nt = {
        "proj_nt01": ProjectFeatureVector(
            project_id="proj_nt01",
            updated_at=ts,
            readme_tokens=["t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10"],
            evidence_completeness=1.0,
        ),
        "proj_nt02": ProjectFeatureVector(
            project_id="proj_nt02",
            updated_at=ts,
            readme_tokens=["t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t11"],
            evidence_completeness=1.0,
        ),
        "proj_nt03": ProjectFeatureVector(
            project_id="proj_nt03",
            updated_at=ts,
            readme_tokens=["t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t11", "t12"],
            evidence_completeness=1.0,
        ),
    }
    # sim(A, B) = 9/11 = 0.818; sim(B, C) = 9/11 = 0.818; sim(A, C) = 8/12 = 0.667
    _, sup_nt, ex_nt = assess_project_duplicates(
        ["proj_nt01", "proj_nt02", "proj_nt03"], vecs_nt, similarity_threshold=0.80
    )
    assert ex_nt is False
    assert sup_nt == {"proj_nt02"}

    # Bounded comparison budget exhaustion
    _, _, ex_budget = assess_project_duplicates(
        ["proj_nt01", "proj_nt02", "proj_nt03"],
        vecs_nt,
        similarity_threshold=0.80,
        max_comparisons=1,
    )
    assert ex_budget is True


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
