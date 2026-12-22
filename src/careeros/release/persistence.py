"""Authoritative, receipt-authenticated release persistence boundary (`T-702` Part 2B)."""

from __future__ import annotations

from datetime import datetime

from careeros.errors import ReleaseError, StaleRevisionError
from careeros.knowledge.entities import Sha256Digest
from careeros.release.models import (
    ReleaseState,
    compute_deployment_verification_digest,
)
from careeros.release.receipts import (
    DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    MAX_CLOCK_SKEW_SECONDS,
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
    ReceiptPurpose,
)
from careeros.release.store import (
    ReleaseStorage,
    ReleaseStoreSnapshot,
    validate_release_store_snapshot,
    validate_snapshot_transition,
)


def _find_new_receipt_for_purpose(
    current: ReleaseStoreSnapshot,
    proposed: ReleaseStoreSnapshot,
    *,
    release_id: str,
    purpose: ReceiptPurpose,
) -> AuthenticatedReceiptEnvelope | None:
    matches = [
        env
        for rcpt_id, env in proposed.receipts.items()
        if rcpt_id not in current.receipts
        and env.release_id == release_id
        and env.purpose == purpose
    ]
    if len(matches) != 1:
        return None
    return matches[0]


class AuthenticatedReleasePersistence:
    """Trusted write boundary authenticating receipts before delegating to `ReleaseStorage`.

    Generic `ReleaseStorage.commit_snapshot()` enforces structural integrity and append-only
    history only. This boundary additionally verifies cryptographic HMAC signatures, key
    policies, issuer/purpose/release/payload bindings, expiry, and trusted evaluation time.

    Production publishing remains disabled (`for_production=True` always fails closed).
    """

    def __init__(
        self,
        storage: ReleaseStorage,
        *,
        receipt_authority: HmacReceiptAuthority,
        expected_issuer_id: str,
        allow_synthetic: bool = False,
        max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    ) -> None:
        if not expected_issuer_id or not expected_issuer_id.strip():
            raise ValueError("expected_issuer_id must be non-empty.")
        if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_CLOCK_SKEW_SECONDS:
            raise ValueError("max_clock_skew_seconds out of permitted bounds.")
        self._storage = storage
        self._receipt_authority = receipt_authority
        self._expected_issuer_id = expected_issuer_id
        self._allow_synthetic = allow_synthetic
        self._max_clock_skew_seconds = max_clock_skew_seconds

    def __repr__(self) -> str:
        return "AuthenticatedReleasePersistence(<redacted>)"

    def load_snapshot(self) -> ReleaseStoreSnapshot:
        """Load and structurally validate the authoritative ReleaseStoreSnapshot."""
        return self._storage.load_snapshot()

    def _verify_envelope_or_raise(
        self,
        envelope: AuthenticatedReceiptEnvelope | None,
        *,
        expected_purpose: ReceiptPurpose,
        expected_release_id: str,
        expected_payload_digest: Sha256Digest,
        evaluation_time: datetime,
        error_code: str,
    ) -> None:
        ok, errs = self._receipt_authority.verify_envelope(
            envelope,
            expected_purpose=expected_purpose,
            expected_issuer_id=self._expected_issuer_id,
            expected_release_id=expected_release_id,
            expected_payload_digest=expected_payload_digest,
            evaluation_time=evaluation_time,
            allow_synthetic=self._allow_synthetic,
            max_clock_skew_seconds=self._max_clock_skew_seconds,
        )
        if not ok:
            raise ReleaseError(
                f"Authenticated persistence rejected {expected_purpose} receipt: "
                f"{', '.join(errs)}.",
                code=error_code,
            )

    def commit_authorized_snapshot(
        self,
        proposed: ReleaseStoreSnapshot,
        *,
        expected_store_revision: int,
        evaluation_time: datetime | None,
        for_production: bool = True,
        expected_approval_payload_digest: Sha256Digest | None = None,
        expected_deployment_payload_digest: Sha256Digest | None = None,
        expected_recovery_payload_digest: Sha256Digest | None = None,
    ) -> ReleaseStoreSnapshot:
        """Authenticate every newly appended protected transition before atomic CAS commit."""
        if for_production:
            raise ReleaseError(
                "Production publishing is disabled in T-702 Part 2B persistence boundary.",
                code="PRODUCTION_PUBLISHING_DISABLED",
            )
        if (
            evaluation_time is None
            or evaluation_time.tzinfo is None
            or evaluation_time.utcoffset() is None
        ):
            raise ReleaseError(
                "Authenticated persistence requires timezone-aware evaluation_time.",
                code="TRUSTED_EVALUATION_TIME_REQUIRED",
            )

        current = self._storage.load_snapshot()
        validated = validate_release_store_snapshot(proposed)

        if validated.snapshot_digest == current.snapshot_digest:
            return current

        if expected_store_revision != current.revision:
            raise StaleRevisionError(
                f"Release store revision conflict: expected {expected_store_revision}, "
                f"actual {current.revision}."
            )
        if validated.revision != current.revision + 1:
            raise ReleaseError(
                "Committed snapshot revision must increment by exactly 1.",
                code="RELEASE_STORE_REVISION_INVALID",
            )

        validate_snapshot_transition(current, validated)

        # Authenticate every newly appended protected transition using reconstructed digests.
        for rel_id, new_lc in validated.lifecycles.items():
            old_lc = current.lifecycles.get(rel_id)
            old_len = len(old_lc.audit_history) if old_lc is not None else 0
            for entry in new_lc.audit_history[old_len:]:
                if (
                    entry.from_state == ReleaseState.AWAITING_APPROVAL
                    and entry.to_state == ReleaseState.APPROVED
                ):
                    if expected_approval_payload_digest is None:
                        raise ReleaseError(
                            "Approval transition requires expected_approval_payload_digest.",
                            code="APPROVAL_PAYLOAD_DIGEST_REQUIRED",
                        )
                    appr_env = _find_new_receipt_for_purpose(
                        current,
                        validated,
                        release_id=rel_id,
                        purpose="release_approval",
                    )
                    self._verify_envelope_or_raise(
                        appr_env,
                        expected_purpose="release_approval",
                        expected_release_id=rel_id,
                        expected_payload_digest=expected_approval_payload_digest,
                        evaluation_time=evaluation_time,
                        error_code="APPROVAL_RECEIPT_INVALID",
                    )
                elif (
                    entry.from_state == ReleaseState.APPROVED
                    and entry.to_state == ReleaseState.DEPLOYING
                ):
                    if expected_deployment_payload_digest is None:
                        raise ReleaseError(
                            "Deployment transition requires expected_deployment_payload_digest.",
                            code="DEPLOYMENT_PAYLOAD_DIGEST_REQUIRED",
                        )
                    dep_env = _find_new_receipt_for_purpose(
                        current,
                        validated,
                        release_id=rel_id,
                        purpose="deployment_authorization",
                    )
                    self._verify_envelope_or_raise(
                        dep_env,
                        expected_purpose="deployment_authorization",
                        expected_release_id=rel_id,
                        expected_payload_digest=expected_deployment_payload_digest,
                        evaluation_time=evaluation_time,
                        error_code="DEPLOYMENT_RECEIPT_INVALID",
                    )
                elif entry.to_state == ReleaseState.PUBLISHED:
                    if old_lc is None or old_lc.state != ReleaseState.VERIFYING:
                        raise ReleaseError(
                            "PUBLISHED persistence requires a stored VERIFYING predecessor.",
                            code="RELEASE_PUBLICATION_BYPASS_REJECTED",
                        )
                    dep = new_lc.deployment_record
                    full_ev = dep.deployment_verification_evidence
                    if full_ev is None or not dep.verification_receipt_id:
                        raise ReleaseError(
                            "PUBLISHED persistence lacks full verification evidence or receipt.",
                            code="VERIFICATION_RECEIPT_REQUIRED",
                        )
                    recomputed_ev_digest = compute_deployment_verification_digest(full_ev)
                    vr_env = validated.receipts.get(dep.verification_receipt_id)
                    self._verify_envelope_or_raise(
                        vr_env,
                        expected_purpose="deployment_verification",
                        expected_release_id=rel_id,
                        expected_payload_digest=recomputed_ev_digest,
                        evaluation_time=evaluation_time,
                        error_code="VERIFICATION_RECEIPT_INVALID",
                    )
                elif entry.to_state == ReleaseState.RESTORED:
                    if not current.last_verified_release_id:
                        raise ReleaseError(
                            "RESTORED persistence requires an authoritative last_verified release.",
                            code="PRIOR_RELEASE_MISSING",
                        )
                    if expected_recovery_payload_digest is None:
                        raise ReleaseError(
                            "RESTORED persistence requires expected_recovery_payload_digest.",
                            code="RECOVERY_PAYLOAD_DIGEST_REQUIRED",
                        )
                    rec_env = _find_new_receipt_for_purpose(
                        current,
                        validated,
                        release_id=rel_id,
                        purpose="recovery_verification",
                    )
                    self._verify_envelope_or_raise(
                        rec_env,
                        expected_purpose="recovery_verification",
                        expected_release_id=rel_id,
                        expected_payload_digest=expected_recovery_payload_digest,
                        evaluation_time=evaluation_time,
                        error_code="RECOVERY_RECEIPT_INVALID",
                    )

        # Independently verify any newly promoted last_verified_release_id receipt.
        if (
            validated.last_verified_release_id is not None
            and validated.last_verified_release_id != current.last_verified_release_id
        ):
            lv_id = validated.last_verified_release_id
            lv_lc = validated.lifecycles[lv_id]
            lv_ev = lv_lc.deployment_record.deployment_verification_evidence
            lv_rcpt_id = lv_lc.deployment_record.verification_receipt_id
            if lv_ev is None or not lv_rcpt_id:
                raise ReleaseError(
                    "Promoted last_verified_release_id lacks complete verification evidence.",
                    code="VERIFICATION_RECEIPT_REQUIRED",
                )
            self._verify_envelope_or_raise(
                validated.receipts.get(lv_rcpt_id),
                expected_purpose="deployment_verification",
                expected_release_id=lv_id,
                expected_payload_digest=compute_deployment_verification_digest(lv_ev),
                evaluation_time=evaluation_time,
                error_code="VERIFICATION_RECEIPT_INVALID",
            )

        return self._storage.commit_snapshot(
            validated,
            expected_revision=expected_store_revision,
        )
