"""Targeted receipt coverage & independent tampering tests (`Prompt 015-B2a1`, `FIX-002`/`003`)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

import careeros.release.receipts as receipts_mod
from careeros.qa.models import QAReportBindings, TrustedExecutionReceipt
from careeros.release.receipts import (
    HmacReceiptAuthority,
    HmacReceiptVerifierAdapter,
    ReceiptPurpose,
    SigningKeyPolicy,
)

_T0 = datetime(2026, 12, 22, 16, 0, tzinfo=UTC)
_DIG_A = f"sha256:{'a' * 64}"
_DIG_B = f"sha256:{'b' * 64}"
_KEY = b"synthetic-32-byte-receipt-cov-key-01"
_ISSUER = "ci_receipt_issuer"
_REL = "rel_20261222_cov"


def _policy(
    *,
    key_id: str = "k1",
    revoked: bool = False,
    issuers: frozenset[str] = frozenset({_ISSUER}),
    purposes: frozenset[ReceiptPurpose] = frozenset({"qa_execution", "release_approval"}),
    not_before: datetime | None = _T0 - timedelta(hours=1),
    not_after: datetime | None = _T0 + timedelta(hours=2),
) -> SigningKeyPolicy:
    return SigningKeyPolicy(
        key_id=key_id,
        authorized_issuers=issuers,
        authorized_purposes=purposes,
        revoked=revoked,
        not_before=not_before,
        not_after=not_after,
    )


def test_group_a_key_policy_validation_branches() -> None:
    # Tampered SigningKeyPolicy schema fails closed
    bad_pol = _policy().model_copy(update={"revoked": "not-a-bool"})
    auth_bad = HmacReceiptAuthority({"k1": _KEY}, key_policies={"k1": bad_pol})
    with pytest.raises(ValueError, match="receipt_signing_key_policy_invalid"):
        auth_bad.issue_receipt(
            receipt_id="rcpt_t_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k1",
            release_id=_REL,
            payload_digest=_DIG_A,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )

    # Revoked key, unauthorized issuer, unauthorized purpose, expired key window
    for name, pol, expected_code in (
        ("revoked", _policy(revoked=True), "receipt_signing_key_revoked"),
        (
            "bad_issuer",
            _policy(issuers=frozenset({"other"})),
            "receipt_signing_key_issuer_unauthorized",
        ),
        (
            "bad_purpose",
            _policy(purposes=frozenset({"release_approval"})),
            "receipt_signing_key_purpose_unauthorized",
        ),
        (
            "expired_key",
            _policy(
                not_before=_T0 - timedelta(hours=5),
                not_after=_T0 - timedelta(hours=1),
            ),
            "receipt_signing_key_expired",
        ),
    ):
        auth = HmacReceiptAuthority({"k1": _KEY}, key_policies={"k1": pol})
        with pytest.raises(ValueError, match=expected_code), pytest.MonkeyPatch.context():
            assert name
            auth.issue_receipt(
                receipt_id="rcpt_kp_001",
                purpose="qa_execution",
                issuer_id=_ISSUER,
                key_id="k1",
                release_id=_REL,
                payload_digest=_DIG_A,
                evidence_classification="synthetic",
                issued_at=_T0,
                expires_at=_T0 + timedelta(minutes=10),
            )


def test_group_b_c_receipt_issuance_and_envelope_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    auth = HmacReceiptAuthority(
        {"k1": _KEY},
        key_policies={"k1": _policy()},
        max_lifetime_seconds=3600,
    )

    # Missing envelope
    assert auth.verify_envelope(
        None,
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id=_REL,
        expected_payload_digest=_DIG_A,
        evaluation_time=_T0,
        allow_synthetic=True,
    ) == (False, ["receipt_envelope_missing"])

    # Invalid ordering & excessive lifetime on issuance
    with pytest.raises(ValueError, match="expires_at"):
        auth.issue_receipt(
            receipt_id="rcpt_ord_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k1",
            release_id=_REL,
            payload_digest=_DIG_A,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0,
        )
    with pytest.raises(ValueError, match="maximum"):
        auth.issue_receipt(
            receipt_id="rcpt_life_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k1",
            release_id=_REL,
            payload_digest=_DIG_A,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(hours=2),
        )

    env = auth.issue_receipt(
        receipt_id="rcpt_ok_001",
        purpose="qa_execution",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=_REL,
        payload_digest=_DIG_A,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=30),
    )

    # Schema-invalid envelope via model_copy
    assert auth.verify_envelope(
        env.model_copy(update={"signature": "NOT_HEX"}),
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id=_REL,
        expected_payload_digest=_DIG_A,
        evaluation_time=_T0,
        allow_synthetic=True,
    ) == (False, ["receipt_envelope_schema_invalid"])

    # All field mismatches + synthetic->production + tampered signature
    ok_all, errs_all = auth.verify_envelope(
        env.model_copy(update={"signature": "0" * 64}),
        expected_purpose="release_approval",
        expected_issuer_id="wrong_issuer",
        expected_release_id="rel_wrong_001",
        expected_payload_digest=_DIG_B,
        evaluation_time=_T0,
        allow_synthetic=False,
    )
    assert not ok_all
    for code in (
        "receipt_purpose_mismatch",
        "receipt_issuer_mismatch",
        "receipt_release_id_mismatch",
        "receipt_payload_digest_mismatch",
        "synthetic_receipt_not_production_authorized",
        "receipt_signature_invalid",
    ):
        assert code in errs_all

    # Invalid validity window at verification
    ok_win, errs_win = auth.verify_envelope(
        env.model_copy(update={"expires_at": _T0 - timedelta(minutes=1)}),
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id=_REL,
        expected_payload_digest=_DIG_A,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_win and "receipt_validity_window_invalid" in errs_win

    # Excessive lifetime at verification
    ok_lt, errs_lt = auth.verify_envelope(
        env.model_copy(update={"expires_at": _T0 + timedelta(hours=3)}),
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id=_REL,
        expected_payload_digest=_DIG_A,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_lt and "receipt_lifetime_exceeded" in errs_lt

    # Unexpected internal verifier exception fails closed with sanitized error
    def _boom(*_args: object, **_kwargs: object) -> str:
        raise RuntimeError("secret-boom")

    monkeypatch.setattr(receipts_mod, "_compute_hmac_hex", _boom)
    assert auth.verify_envelope(
        env,
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id=_REL,
        expected_payload_digest=_DIG_A,
        evaluation_time=_T0,
        allow_synthetic=True,
    ) == (False, ["receipt_verifier_error"])


def test_group_d_qa_receipt_adapter_branches() -> None:
    auth = HmacReceiptAuthority({"k1": _KEY}, key_policies={"k1": _policy()})
    env = auth.issue_receipt(
        receipt_id="rcpt_adp_001",
        purpose="qa_execution",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=_REL,
        payload_digest=_DIG_A,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=30),
    )
    adapter = HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=env,
        expected_issuer_id=_ISSUER,
        expected_release_id=_REL,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    bindings = QAReportBindings(snapshot_digest=_DIG_A)
    rcpt_ok = TrustedExecutionReceipt(
        execution_id="exec_cov_001",
        report_digest=_DIG_A,
        snapshot_digest=_DIG_A,
        candidate_id=_REL,
        evidence_classification="synthetic",
        verifier_kind="independent_reexecution",
        verified_at=_T0,
    )
    assert adapter.verify_receipt(
        rcpt_ok, expected_bindings=bindings, evidence_classification="synthetic"
    )
    # Snapshot digest mismatch
    assert not adapter.verify_receipt(
        rcpt_ok.model_copy(update={"snapshot_digest": _DIG_B}),
        expected_bindings=bindings,
        evidence_classification="synthetic",
    )
    # Candidate ID mismatch
    assert not adapter.verify_receipt(
        rcpt_ok.model_copy(update={"candidate_id": "rel_other_001"}),
        expected_bindings=bindings,
        evidence_classification="synthetic",
    )
