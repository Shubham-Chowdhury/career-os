"""HMAC-SHA256 authenticated receipt envelopes and QA verifier adapter (`MOD-08`, `T-702`)."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from typing import Annotated, Any, Final, Literal

from pydantic import Field, StrictStr

from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.qa.models import QAReportBindings, TrustedExecutionReceipt
from careeros.release.models import canonical_release_json

_RECEIPT_DOMAIN: Final[bytes] = b"careeros:release:receipt:v1\n"
_RECEIPT_ID_PATTERN: Final[str] = r"^rcpt_[a-zA-Z0-9_-]{3,64}$"
_RELEASE_ID_PATTERN: Final[str] = r"^rel_[a-zA-Z0-9_-]{3,64}$"
_HEX64_PATTERN: Final[str] = r"^[0-9a-f]{64}$"

ReceiptPurpose = Literal[
    "qa_execution",
    "release_approval",
    "deployment_authorization",
    "recovery_verification",
]


class AuthenticatedReceiptEnvelope(StrictBaseModel):
    """Domain-separated HMAC-SHA256 receipt envelope bound to issuer, purpose, and expiry."""

    receipt_id: Annotated[str, Field(pattern=_RECEIPT_ID_PATTERN)]
    purpose: ReceiptPurpose
    issuer_id: NonEmptyStr = Field(max_length=128)
    key_id: NonEmptyStr = Field(max_length=128)
    release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    payload_digest: Sha256Digest
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    issued_at: UtcDatetime
    expires_at: UtcDatetime
    signature: Annotated[StrictStr, Field(pattern=_HEX64_PATTERN)]


def _signing_bytes(
    *,
    receipt_id: str,
    purpose: ReceiptPurpose,
    issuer_id: str,
    key_id: str,
    release_id: str,
    payload_digest: str,
    evidence_classification: str,
    issued_at: datetime,
    expires_at: datetime,
) -> bytes:
    payload: dict[str, Any] = {
        "receipt_id": receipt_id,
        "purpose": purpose,
        "issuer_id": issuer_id,
        "key_id": key_id,
        "release_id": release_id,
        "payload_digest": payload_digest,
        "evidence_classification": evidence_classification,
        "issued_at": issued_at.isoformat(),
        "expires_at": expires_at.isoformat(),
    }
    return _RECEIPT_DOMAIN + canonical_release_json(payload)


def _compute_hmac_hex(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


class HmacReceiptAuthority:
    """Trusted HMAC-SHA256 receipt issuer/verifier with injected key material.

    Keys must be supplied outside candidate control. No production secrets are embedded here.
    """

    def __init__(self, key_ring: dict[str, bytes]) -> None:
        self._key_ring: dict[str, bytes] = dict(key_ring)

    def issue_receipt(
        self,
        *,
        receipt_id: str,
        purpose: ReceiptPurpose,
        issuer_id: str,
        key_id: str,
        release_id: str,
        payload_digest: Sha256Digest,
        evidence_classification: Literal["synthetic", "hosted_ci", "production"],
        issued_at: datetime,
        expires_at: datetime,
    ) -> AuthenticatedReceiptEnvelope:
        """Sign and return a domain-separated receipt envelope."""
        key = self._key_ring.get(key_id)
        if not key:
            raise ValueError("Unknown or empty signing key_id.")
        if expires_at <= issued_at:
            raise ValueError("Receipt expires_at must be after issued_at.")
        sig = _compute_hmac_hex(
            key,
            _signing_bytes(
                receipt_id=receipt_id,
                purpose=purpose,
                issuer_id=issuer_id,
                key_id=key_id,
                release_id=release_id,
                payload_digest=payload_digest,
                evidence_classification=evidence_classification,
                issued_at=issued_at,
                expires_at=expires_at,
            ),
        )
        return AuthenticatedReceiptEnvelope(
            receipt_id=receipt_id,
            purpose=purpose,
            issuer_id=issuer_id,
            key_id=key_id,
            release_id=release_id,
            payload_digest=payload_digest,
            evidence_classification=evidence_classification,
            issued_at=issued_at,
            expires_at=expires_at,
            signature=sig,
        )

    def verify_envelope(
        self,
        envelope: AuthenticatedReceiptEnvelope | None,
        *,
        expected_purpose: ReceiptPurpose,
        expected_issuer_id: str,
        expected_release_id: str,
        expected_payload_digest: Sha256Digest,
        evaluation_time: datetime,
        allow_synthetic: bool = False,
    ) -> tuple[bool, list[str]]:
        """Fail-closed constant-time verification of a signed receipt envelope."""
        if envelope is None:
            return False, ["receipt_envelope_missing"]
        try:
            errors: list[str] = []
            if envelope.purpose != expected_purpose:
                errors.append("receipt_purpose_mismatch")
            if envelope.issuer_id != expected_issuer_id:
                errors.append("receipt_issuer_mismatch")
            if envelope.release_id != expected_release_id:
                errors.append("receipt_release_id_mismatch")
            if envelope.payload_digest != expected_payload_digest:
                errors.append("receipt_payload_digest_mismatch")
            if envelope.expires_at <= envelope.issued_at:
                errors.append("receipt_validity_window_invalid")
            if evaluation_time < envelope.issued_at:
                errors.append("receipt_issued_in_future")
            if evaluation_time > envelope.expires_at:
                errors.append("receipt_expired")
            if not allow_synthetic and envelope.evidence_classification != "production":
                errors.append("synthetic_receipt_not_production_authorized")

            key = self._key_ring.get(envelope.key_id)
            if not key:
                errors.append("receipt_signing_key_unknown")
            else:
                expected_sig = _compute_hmac_hex(
                    key,
                    _signing_bytes(
                        receipt_id=envelope.receipt_id,
                        purpose=envelope.purpose,
                        issuer_id=envelope.issuer_id,
                        key_id=envelope.key_id,
                        release_id=envelope.release_id,
                        payload_digest=envelope.payload_digest,
                        evidence_classification=envelope.evidence_classification,
                        issued_at=envelope.issued_at,
                        expires_at=envelope.expires_at,
                    ),
                )
                if not hmac.compare_digest(envelope.signature, expected_sig):
                    errors.append("receipt_signature_invalid")

            return not errors, sorted(set(errors))
        except Exception:
            return False, ["receipt_verifier_error"]


class HmacReceiptVerifierAdapter:
    """Adapter connecting `HmacReceiptAuthority` to `qa.models.ReceiptVerifierProtocol`."""

    def __init__(
        self,
        *,
        authority: HmacReceiptAuthority,
        envelope: AuthenticatedReceiptEnvelope,
        expected_issuer_id: str,
        expected_release_id: str,
        evaluation_time: datetime,
        allow_synthetic: bool = False,
    ) -> None:
        self._authority = authority
        self._envelope = envelope
        self._expected_issuer_id = expected_issuer_id
        self._expected_release_id = expected_release_id
        self._evaluation_time = evaluation_time
        self._allow_synthetic = allow_synthetic

    def verify_receipt(
        self,
        receipt: TrustedExecutionReceipt,
        *,
        expected_bindings: QAReportBindings,
        evidence_classification: Literal["synthetic", "hosted_ci", "production"],
    ) -> bool:
        if receipt.snapshot_digest != expected_bindings.snapshot_digest:
            return False
        if (
            receipt.evidence_classification != evidence_classification
            or self._envelope.evidence_classification != receipt.evidence_classification
        ):
            return False
        ok, _ = self._authority.verify_envelope(
            self._envelope,
            expected_purpose="qa_execution",
            expected_issuer_id=self._expected_issuer_id,
            expected_release_id=self._expected_release_id,
            expected_payload_digest=receipt.report_digest,
            evaluation_time=self._evaluation_time,
            allow_synthetic=self._allow_synthetic,
        )
        return ok
