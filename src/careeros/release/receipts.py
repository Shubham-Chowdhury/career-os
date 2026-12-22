"""HMAC-SHA256 authenticated receipt envelopes and mandatory key policy (`MOD-08`, `T-702`).

Note: Minimum 32-byte key length alone does not guarantee sufficient production entropy.
Production keys must be provisioned via CSPRNG/KMS outside candidate control (`T-801`).
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from typing import Annotated, Any, Final, Literal

from pydantic import Field, StrictBool, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.qa.models import QAReportBindings, TrustedExecutionReceipt
from careeros.release.models import canonical_release_json

_RECEIPT_DOMAIN: Final[bytes] = b"careeros:release:receipt:v1\n"
_RECEIPT_ID_PATTERN: Final[str] = r"^rcpt_[a-zA-Z0-9_-]{3,64}$"
_RELEASE_ID_PATTERN: Final[str] = r"^rel_[a-zA-Z0-9_-]{3,64}$"
_HEX64_PATTERN: Final[str] = r"^[0-9a-f]{64}$"

MIN_SIGNING_KEY_BYTES: Final[int] = 32
MAX_RECEIPT_LIFETIME_SECONDS: Final[int] = 86400
DEFAULT_MAX_CLOCK_SKEW_SECONDS: Final[int] = 60
MAX_CLOCK_SKEW_SECONDS: Final[int] = 300

ReceiptPurpose = Literal[
    "qa_execution",
    "release_approval",
    "deployment_authorization",
    "deployment_verification",
    "recovery_verification",
]


class SigningKeyPolicy(StrictBaseModel):
    """Per-key authorization, rotation window, and revocation policy (`REL-F07`)."""

    key_id: NonEmptyStr = Field(max_length=128)
    authorized_issuers: frozenset[StrictStr] = Field(default_factory=frozenset)
    authorized_purposes: frozenset[ReceiptPurpose] = Field(default_factory=frozenset)
    revoked: StrictBool = False
    not_before: UtcDatetime | None = None
    not_after: UtcDatetime | None = None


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
    """Trusted HMAC-SHA256 receipt issuer/verifier with mandatory key authorization policy.

    Keys must be supplied outside candidate control. No production secrets are embedded here.
    """

    def __init__(
        self,
        key_ring: dict[str, bytes],
        *,
        key_policies: dict[str, SigningKeyPolicy],
        max_lifetime_seconds: int = MAX_RECEIPT_LIFETIME_SECONDS,
        max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    ) -> None:
        if max_lifetime_seconds < 1 or max_lifetime_seconds > MAX_RECEIPT_LIFETIME_SECONDS:
            raise ValueError("max_lifetime_seconds out of permitted bounds.")
        if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_CLOCK_SKEW_SECONDS:
            raise ValueError("max_clock_skew_seconds out of permitted bounds.")
        self._key_ring: dict[str, bytes] = dict(key_ring)
        self._key_policies: dict[str, SigningKeyPolicy] = dict(key_policies)
        self._max_lifetime_seconds = max_lifetime_seconds
        self._max_clock_skew_seconds = max_clock_skew_seconds

    def __repr__(self) -> str:
        return "HmacReceiptAuthority(<redacted>)"

    def _check_key_and_policy(
        self,
        *,
        key_id: str,
        issuer_id: str,
        purpose: ReceiptPurpose,
        evaluation_time: datetime,
    ) -> tuple[bytes | None, SigningKeyPolicy | None, list[str]]:
        key = self._key_ring.get(key_id)
        if not isinstance(key, bytes) or len(key) == 0:
            return None, None, ["receipt_signing_key_unknown"]
        if len(key) < MIN_SIGNING_KEY_BYTES:
            return None, None, ["receipt_signing_key_too_short"]

        raw_policy = self._key_policies.get(key_id)
        if raw_policy is None:
            return None, None, ["receipt_signing_key_unauthorized"]
        try:
            policy = SigningKeyPolicy.model_validate(
                raw_policy.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError):
            return None, None, ["receipt_signing_key_policy_invalid"]

        errors: list[str] = []
        if policy.key_id != key_id:
            errors.append("receipt_signing_key_policy_mismatch")
        if (
            policy.not_before is not None
            and policy.not_after is not None
            and policy.not_after <= policy.not_before
        ):
            errors.append("receipt_signing_key_window_invalid")
        if policy.revoked:
            errors.append("receipt_signing_key_revoked")
        if issuer_id not in policy.authorized_issuers:
            errors.append("receipt_signing_key_issuer_unauthorized")
        if purpose not in policy.authorized_purposes:
            errors.append("receipt_signing_key_purpose_unauthorized")
        if policy.not_before is not None and evaluation_time < policy.not_before:
            errors.append("receipt_signing_key_not_yet_valid")
        if policy.not_after is not None and evaluation_time > policy.not_after:
            errors.append("receipt_signing_key_expired")
        if errors:
            return None, policy, errors
        return key, policy, []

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
        """Sign and return a domain-separated receipt envelope enforcing mandatory key policy."""
        if expires_at <= issued_at:
            raise ValueError("Receipt expires_at must be after issued_at.")
        lifetime = (expires_at - issued_at).total_seconds()
        if lifetime > self._max_lifetime_seconds:
            raise ValueError("Receipt lifetime exceeds configured maximum.")
        key, policy, key_errors = self._check_key_and_policy(
            key_id=key_id,
            issuer_id=issuer_id,
            purpose=purpose,
            evaluation_time=issued_at,
        )
        if key is None or policy is None or key_errors:
            code = key_errors[0] if key_errors else "receipt_signing_key_unknown"
            raise ValueError(f"Unknown or unauthorized signing key: {code}.")
        if policy.not_after is not None and expires_at > policy.not_after:
            raise ValueError("Receipt expires_at exceeds signing key validity window.")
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
        max_clock_skew_seconds: int | None = None,
    ) -> tuple[bool, list[str]]:
        """Fail-closed constant-time verification of a signed receipt envelope."""
        if envelope is None:
            return False, ["receipt_envelope_missing"]
        try:
            validated = AuthenticatedReceiptEnvelope.model_validate(
                envelope.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError):
            return False, ["receipt_envelope_schema_invalid"]

        skew = (
            self._max_clock_skew_seconds
            if max_clock_skew_seconds is None
            else min(max_clock_skew_seconds, self._max_clock_skew_seconds)
        )
        try:
            errors: list[str] = []
            if validated.purpose != expected_purpose:
                errors.append("receipt_purpose_mismatch")
            if validated.issuer_id != expected_issuer_id:
                errors.append("receipt_issuer_mismatch")
            if validated.release_id != expected_release_id:
                errors.append("receipt_release_id_mismatch")
            if validated.payload_digest != expected_payload_digest:
                errors.append("receipt_payload_digest_mismatch")
            if validated.expires_at <= validated.issued_at:
                errors.append("receipt_validity_window_invalid")
            else:
                lifetime = (validated.expires_at - validated.issued_at).total_seconds()
                if lifetime > self._max_lifetime_seconds:
                    errors.append("receipt_lifetime_exceeded")
            if (validated.issued_at - evaluation_time).total_seconds() > skew:
                errors.append("receipt_issued_in_future")
            if evaluation_time > validated.expires_at:
                errors.append("receipt_expired")
            if not allow_synthetic and validated.evidence_classification != "production":
                errors.append("synthetic_receipt_not_production_authorized")

            key, _, key_errors = self._check_key_and_policy(
                key_id=validated.key_id,
                issuer_id=validated.issuer_id,
                purpose=validated.purpose,
                evaluation_time=evaluation_time,
            )
            errors.extend(key_errors)
            if key is not None:
                expected_sig = _compute_hmac_hex(
                    key,
                    _signing_bytes(
                        receipt_id=validated.receipt_id,
                        purpose=validated.purpose,
                        issuer_id=validated.issuer_id,
                        key_id=validated.key_id,
                        release_id=validated.release_id,
                        payload_digest=validated.payload_digest,
                        evidence_classification=validated.evidence_classification,
                        issued_at=validated.issued_at,
                        expires_at=validated.expires_at,
                    ),
                )
                if not hmac.compare_digest(validated.signature, expected_sig):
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
        max_clock_skew_seconds: int | None = None,
    ) -> None:
        self._authority = authority
        self._envelope = envelope
        self._expected_issuer_id = expected_issuer_id
        self._expected_release_id = expected_release_id
        self._evaluation_time = evaluation_time
        self._allow_synthetic = allow_synthetic
        self._max_clock_skew_seconds = max_clock_skew_seconds

    def verify_receipt(
        self,
        receipt: TrustedExecutionReceipt,
        *,
        expected_bindings: QAReportBindings,
        evidence_classification: Literal["synthetic", "hosted_ci", "production"],
    ) -> bool:
        if receipt.snapshot_digest != expected_bindings.snapshot_digest:
            return False
        if receipt.candidate_id != self._expected_release_id:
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
            max_clock_skew_seconds=self._max_clock_skew_seconds,
        )
        return ok
