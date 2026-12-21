"""Group F tests: QA orchestration, exception safety, CLI demo, and release boundary."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from io import StringIO

import pytest

from careeros.cli import main as cli_main
from careeros.qa.models import QAGateStatus, QAStatus, verify_report_binding
from careeros.qa.service import run_core_qa
from careeros.qa.synthetic import build_synthetic_qa_candidate, run_synthetic_qa_demo

_TS = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)


def test_core_qa_orchestration_and_browser_gate_blocking() -> None:
    cand = build_synthetic_qa_candidate()
    r1 = run_core_qa(cand, evaluated_at=_TS)
    r2 = run_core_qa(cand, evaluated_at=_TS)
    assert r1.report_digest == r2.report_digest
    assert r1.status == QAStatus.CORE_PASSED
    assert r1.core_qa_passed is True
    assert r1.release_ready is False
    ok, errs = verify_report_binding(r1, r1.bindings)
    assert not ok and errs == ["release_qa_incomplete"]


def test_core_qa_fails_on_canary_no_candidate_and_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cand = build_synthetic_qa_candidate()
    probe = cand.model_copy(
        update={"extra_public_surfaces": {"leak.txt": "ghp_" + ("X" * 24)}}
    )
    r_leak = run_core_qa(probe, evaluated_at=_TS)
    assert r_leak.status == QAStatus.FAILED
    assert r_leak.core_qa_passed is False
    assert r_leak.release_ready is False

    empty_cand = cand.model_copy(update={"cv_document": None, "portfolio_content": None})
    r_empty = run_core_qa(empty_cand, evaluated_at=_TS)
    assert r_empty.status == QAStatus.FAILED

    import careeros.qa.service as qa_svc

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("boom sensitive token ghp_should_not_leak")

    monkeypatch.setattr(qa_svc, "run_privacy_secret_gate", _boom)
    r_exc = run_core_qa(cand, evaluated_at=_TS)
    priv_gate = next(g for g in r_exc.gates if g.gate_id == "qa_privacy_secret_scan")
    assert priv_gate.status == QAGateStatus.FAIL
    assert priv_gate.finding_codes == ["gate_execution_exception"]
    assert "ghp_should_not_leak" not in r_exc.model_dump_json()


def test_cli_qa_demo_and_synthetic_helper() -> None:
    demo = run_synthetic_qa_demo()
    assert demo["status"] == "ok"
    assert demo["core_qa_passed"] is True
    assert demo["release_ready"] is False
    assert demo["canary_probe_rejected"] is True

    out, err = StringIO(), StringIO()
    assert cli_main(["qa", "demo"], stdout=out, stderr=err) == 0
    payload = json.loads(out.getvalue())
    assert payload["status"] == "ok"
    assert payload["synthetic_demo"] is True
    assert payload["evidence_classification"] == "synthetic"
    assert payload["core_qa_passed"] is True
    assert payload["release_ready"] is False
    assert payload["live_deployment_performed"] is False
    assert len(payload["browser_gates_pending"]) == 3
