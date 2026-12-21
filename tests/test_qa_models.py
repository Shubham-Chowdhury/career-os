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


def test_qa_f10_trusted_execution_verification_boundary() -> None:
    from careeros.qa.models import TrustedExecutionReceipt, verify_trusted_qa_report

    class _FakeVerifier:
        def __init__(self, *, result: bool = True, boom: bool = False) -> None:
            self._result = result
            self._boom = boom

        def verify_receipt(
            self,
            receipt: TrustedExecutionReceipt,
            *,
            expected_bindings: QAReportBindings,
            evidence_classification: str,
        ) -> bool:
            if self._boom:
                raise RuntimeError("secret_verifier_canary_token")
            return self._result and receipt.report_digest is not None

    r_rel = _make_report(
        _passing_gates(include_browser_pass=True),
        status=QAStatus.RELEASE_READY,
        release_ready=True,
    )
    receipt = TrustedExecutionReceipt(
        execution_id="exec_synth_001",
        report_digest=r_rel.report_digest,
        snapshot_digest=r_rel.bindings.snapshot_digest,
        candidate_id="cand_001",
        evidence_classification="synthetic",
        verifier_kind="independent_reexecution",
        verified_at=_TS,
    )
    ok_verifier = _FakeVerifier(result=True)

    # Matching digest alone WITHOUT receipt or verifier fails closed
    ok_no_rec, errs_no_rec = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=None,
        expected_candidate_id="cand_001",
        allow_synthetic=True,
    )
    assert not ok_no_rec and "missing_trusted_execution_receipt" in errs_no_rec

    # Missing expected_candidate_id fails closed
    ok_no_exp_cid, errs_no_exp_cid = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=receipt,
        receipt_verifier=ok_verifier,
        expected_candidate_id=None,
        allow_synthetic=True,
    )
    assert not ok_no_exp_cid and "missing_expected_candidate_id" in errs_no_exp_cid

    # Missing receipt.candidate_id fails closed
    no_cid_rec = receipt.model_copy(update={"candidate_id": None})
    ok_no_rcid, errs_no_rcid = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=no_cid_rec,
        receipt_verifier=ok_verifier,
        expected_candidate_id="cand_001",
        allow_synthetic=True,
    )
    assert not ok_no_rcid and "missing_receipt_candidate_id" in errs_no_rcid

    # Malformed receipt via model_copy fails closed with zero leaked canary
    bad_rec_schema = receipt.model_copy(update={"verifier_kind": "CANARY_BAD_VERIFIER"})
    ok_rschema, errs_rschema = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=bad_rec_schema,
        receipt_verifier=ok_verifier,
        expected_candidate_id="cand_001",
        allow_synthetic=True,
    )
    assert not ok_rschema and "execution_receipt_schema_invalid" in errs_rschema
    assert "CANARY_BAD_VERIFIER" not in str(errs_rschema)

    # Receipt with matching digests WITHOUT trusted receipt_verifier fails closed
    ok_no_ver, errs_no_ver = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=receipt,
        receipt_verifier=None,
        allow_synthetic=True,
    )
    assert not ok_no_ver and "missing_trusted_receipt_verifier" in errs_no_ver

    # Rejected issuer fails closed
    ok_rej, errs_rej = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=receipt,
        receipt_verifier=_FakeVerifier(result=False),
        allow_synthetic=True,
    )
    assert not ok_rej and "unauthenticated_execution_receipt" in errs_rej

    # Verifier exception fails closed with zero leaked secret
    ok_exc, errs_exc = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=receipt,
        receipt_verifier=_FakeVerifier(boom=True),
        allow_synthetic=True,
    )
    assert not ok_exc and "receipt_verifier_exception" in errs_exc
    assert "secret_verifier_canary_token" not in str(errs_exc)

    # Replay / cross-candidate mismatch fails closed
    ok_cand, errs_cand = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=receipt,
        receipt_verifier=ok_verifier,
        expected_candidate_id="cand_other_999",
        allow_synthetic=True,
    )
    assert not ok_cand and "execution_receipt_candidate_mismatch" in errs_cand

    # Synthetic receipt rejected when production is required
    ok_prod, errs_prod = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=receipt,
        receipt_verifier=ok_verifier,
        allow_synthetic=False,
    )
    assert not ok_prod and "synthetic_evidence_not_production_authorized" in errs_prod

    # Synthetic receipt accepted only when allow_synthetic=True, verifier passes, and match
    ok_syn, errs_syn = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=receipt,
        receipt_verifier=ok_verifier,
        expected_candidate_id="cand_001",
        allow_synthetic=True,
    )
    assert ok_syn and errs_syn == []

    # Receipt mismatch on report_digest or snapshot_digest fails closed
    bad_rec = receipt.model_copy(update={"report_digest": _SHA_B, "snapshot_digest": _SHA_B})
    ok_bad, errs_bad = verify_trusted_qa_report(
        r_rel,
        expected_bindings=r_rel.bindings,
        execution_receipt=bad_rec,
        receipt_verifier=ok_verifier,
        allow_synthetic=True,
    )
    assert not ok_bad
    assert "execution_receipt_digest_mismatch" in errs_bad
    assert "execution_receipt_snapshot_mismatch" in errs_bad

    # Malformed report via model_copy fails closed with zero leaked canary
    bad_rep = r_rel.model_copy(update={"status": "CANARY_SECRET_STATUS"})
    ok_inv, errs_inv = verify_trusted_qa_report(
        bad_rep,
        expected_bindings=r_rel.bindings,
        execution_receipt=receipt,
        receipt_verifier=ok_verifier,
        allow_synthetic=True,
    )
    assert not ok_inv and errs_inv == ["report_schema_invalid"]

    # Browser-pending report cannot authorize release even with valid receipt + verifier
    r_pending = _make_report(_passing_gates(include_browser_pass=False))
    pend_rec = receipt.model_copy(update={"report_digest": r_pending.report_digest})
    ok_pend, errs_pend = verify_trusted_qa_report(
        r_pending,
        expected_bindings=r_pending.bindings,
        execution_receipt=pend_rec,
        receipt_verifier=ok_verifier,
        allow_synthetic=True,
    )
    assert not ok_pend
    assert "required_gate_not_passing" in errs_pend
    assert "release_qa_incomplete" in errs_pend
