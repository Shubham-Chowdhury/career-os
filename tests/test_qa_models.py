"""Group A tests: strict QA contracts, digest binding, and fail-closed invariants."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QAFinding,
    QAGateResult,
    QAGateStatus,
    QAReport,
    QAReportBindings,
    QASeverity,
    QAStatus,
    compute_qa_report_digest,
    verify_report_binding,
)

_TS = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
_SHA_A = f"sha256:{'a' * 64}"
_SHA_B = f"sha256:{'b' * 64}"


def _passing_gates(*, include_browser_pass: bool = False) -> list[QAGateResult]:
    core = [QAGateResult(gate_id=gid, status=QAGateStatus.PASS) for gid in REQUIRED_CORE_GATE_IDS]
    b_status = QAGateStatus.PASS if include_browser_pass else QAGateStatus.NOT_RUN
    browser = [QAGateResult(gate_id=gid, status=b_status) for gid in REQUIRED_BROWSER_GATE_IDS]
    return sorted([*core, *browser], key=lambda g: g.gate_id)


def _make_report(
    gates: list[QAGateResult],
    *,
    status: QAStatus = QAStatus.CORE_PASSED,
    core_qa_passed: bool = True,
    release_ready: bool = False,
    ts: datetime = _TS,
    bindings: QAReportBindings | None = None,
) -> QAReport:
    bnd = bindings or QAReportBindings(snapshot_digest=_SHA_A, source_revision="rev_001")
    dig = compute_qa_report_digest(
        schema_version="1.0.0",
        status=status,
        core_qa_passed=core_qa_passed,
        release_ready=release_ready,
        evidence_classification="synthetic",
        bindings=bnd,
        gates=gates,
    )
    return QAReport(
        status=status,
        core_qa_passed=core_qa_passed,
        release_ready=release_ready,
        evidence_classification="synthetic",
        bindings=bnd,
        gates=gates,
        report_digest=dig,
        evaluated_at=ts,
    )


def test_valid_report_and_deterministic_digest_excludes_timestamp() -> None:
    r1 = _make_report(_passing_gates(), ts=datetime(2026, 12, 21, 10, 0, tzinfo=UTC))
    r2 = _make_report(_passing_gates(), ts=datetime(2026, 12, 21, 18, 30, tzinfo=UTC))
    assert r1.report_digest == r2.report_digest
    assert r1.core_qa_passed is True
    assert r1.release_ready is False

    ok, errs = verify_report_binding(r1, r1.bindings)
    assert not ok
    assert errs == ["release_qa_incomplete"]


def test_reject_missing_duplicate_and_contradictory_gates() -> None:
    # Contradictory PASS with CRITICAL finding
    with pytest.raises(ValidationError, match="cannot report PASS"):
        QAGateResult(
            gate_id="qa_privacy_secret_scan",
            status=QAGateStatus.PASS,
            findings=[
                QAFinding(
                    code="leak_github_pat_classic",
                    severity=QASeverity.CRITICAL,
                    location="cv",
                    detail="redacted",
                )
            ],
        )

    # Missing mandatory core gate
    with pytest.raises(ValidationError, match="Missing required core QA gates"):
        _make_report(_passing_gates()[1:])

    # Duplicate gate ID
    dup_gates = [
        *_passing_gates(),
        QAGateResult(gate_id="qa_schema_integrity", status=QAGateStatus.PASS),
    ]
    with pytest.raises(ValidationError, match="Duplicate gate_id"):
        _make_report(dup_gates)

    # Contradictory core_qa_passed=True with FAIL gate
    bad_gates = [
        QAGateResult(gate_id=g.gate_id, status=QAGateStatus.FAIL)
        if g.gate_id == "qa_privacy_secret_scan"
        else g
        for g in _passing_gates()
    ]
    with pytest.raises(ValidationError, match="core_qa_passed cannot be True"):
        _make_report(bad_gates, core_qa_passed=True)

    # Browser QA NOT_RUN cannot authorize release
    with pytest.raises(ValidationError, match="release_ready cannot be True"):
        _make_report(_passing_gates(include_browser_pass=False), release_ready=True)

    # Tampered digest rejected on explicit validation and in-memory binding check
    r_ok = _make_report(_passing_gates())
    tampered_payload = r_ok.model_dump(mode="python")
    tampered_payload["report_digest"] = _SHA_B
    with pytest.raises(ValidationError, match="report_digest"):
        QAReport.model_validate(tampered_payload)

    tampered = r_ok.model_copy(update={"report_digest": _SHA_B})
    ok_t, errs_t = verify_report_binding(tampered, r_ok.bindings)
    assert not ok_t and "report_digest_mismatch" in errs_t

    # Candidate binding mismatch rejected
    ok_b, errs_b = verify_report_binding(
        r_ok, QAReportBindings(snapshot_digest=_SHA_B, source_revision="rev_002")
    )
    assert not ok_b and "candidate_bindings_mismatch" in errs_b
    assert "release_qa_incomplete" in errs_b

    # All browser gates PASS allows release_ready=True verification
    r_rel = _make_report(
        _passing_gates(include_browser_pass=True),
        status=QAStatus.RELEASE_READY,
        release_ready=True,
    )
    ok_rel, errs_rel = verify_report_binding(r_rel, r_rel.bindings)
    assert ok_rel and errs_rel == []
