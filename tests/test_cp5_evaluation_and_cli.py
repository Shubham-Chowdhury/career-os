"""Tests for CP-5 AI evaluation harness and learning/evaluation CLI commands (K, L, M)."""

from __future__ import annotations

import json
from io import StringIO

from careeros.cli import main as cli_main
from careeros.intelligence.evaluation import run_cp5_ai_evaluation_harness


def test_group_k_l_cp5_evaluation_harness() -> None:
    res = run_cp5_ai_evaluation_harness()
    assert res.synthetic_corpus_only is True
    assert res.unsupported_claims_accepted == 0
    assert res.unsupported_claim_acceptance_rate == 0.0
    assert res.all_pillars_passed is True
    assert len(res.pillars) == 5
    for pillar in res.pillars:
        assert pillar.passed is True
        assert pillar.checks_passed == pillar.checks_total


def test_group_m_cli_learning_demo_and_evaluate_demo() -> None:
    out_learn = StringIO()
    rc_learn = cli_main(["learning", "demo"], stdout=out_learn, stderr=StringIO())
    assert rc_learn == 0
    learn_data = json.loads(out_learn.getvalue())
    assert learn_data["status"] == "ok"
    assert learn_data["synthetic_demo"] is True
    assert learn_data["cold_start_status"] == "insufficient_data"
    assert learn_data["cold_start_fallback"] is True
    assert learn_data["trained_status"] == "candidate_trained"
    assert learn_data["lifecycle_status"] == "candidate"
    assert learn_data["auto_promoted"] is False

    out_eval = StringIO()
    rc_eval = cli_main(["intelligence", "evaluate-demo"], stdout=out_eval, stderr=StringIO())
    assert rc_eval == 0
    eval_data = json.loads(out_eval.getvalue())
    assert eval_data["status"] == "ok"
    assert eval_data["synthetic_demo"] is True
    assert eval_data["all_pillars_passed"] is True
    assert eval_data["unsupported_claim_acceptance_rate"] == 0.0

    out_bad = StringIO()
    rc_bad = cli_main(["learning"], stdout=out_bad, stderr=StringIO())
    assert rc_bad == 2
    assert json.loads(out_bad.getvalue())["error_code"] == "INPUT_VALIDATION_ERROR"


def test_cp5_ml_pillar_reports_failure_when_worker_times_out() -> None:
    from unittest.mock import patch

    from careeros.errors import LearningError
    from careeros.intelligence.evaluation import _evaluate_ml_pillar

    with patch(
        "careeros.learning.trainer.train_logistic_regression",
        side_effect=LearningError("Candidate model training exceeded wall-clock deadline."),
    ):
        pillar = _evaluate_ml_pillar()
    assert pillar.pillar == "E_ml_integrity"
    assert pillar.passed is False
    assert any("ml_worker_unavailable" in d for d in pillar.details)
