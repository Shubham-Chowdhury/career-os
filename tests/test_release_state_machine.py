"""Tests for the 13-state release lifecycle state machine (`MOD-08`, `T-702` Part 2A)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal

import pytest

from careeros.errors import ReleaseError
from careeros.release.models import (
    PERMITTED_TRANSITIONS,
    TERMINAL_STATES,
    CandidateApprovalBinding,
    DeploymentVerificationEvidence,
    LiveVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    compute_manifest_digest,
)
from careeros.release.receipts import HmacReceiptAuthority, SigningKeyPolicy
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    RecoveryPayloadContext,
    RecoveryVerificationContext,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    SyntheticDeploymentVerifier,
    SyntheticRecoveryVerifier,
    compute_recovery_verification_digest,
)

_T0 = datetime(2026, 12, 22, 1, 0, tzinfo=UTC)
_SHA_A = f"sha256:{'a' * 64}"
_SHA_B = f"sha256:{'b' * 64}"
_SHA_C = f"sha256:{'c' * 64}"
_SHA_D = f"sha256:{'d' * 64}"
_SYNTH_KEY = b"synthetic-test-key-not-for-production-0001"
_ISSUER = "issuer_synth"
_AUTH = HmacReceiptAuthority(
    {"k1": _SYNTH_KEY},
    key_policies={
        "k1": SigningKeyPolicy(
            key_id="k1",
            authorized_issuers=frozenset({_ISSUER}),
            authorized_purposes=frozenset(
                {
                    "qa_execution",
                    "release_approval",
                    "deployment_authorization",
                    "deployment_verification",
                    "recovery_verification",
                }
            ),
        )
    },
)


class _AllowPriorAuth:
    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool:
        return prior_release_id == prior_binding.release_id


def _binding(*, release_id: str = "rel_20261222_001") -> CandidateApprovalBinding:
    return CandidateApprovalBinding(
        release_id=release_id,
        previous_release_id="rel_20261212_001",
        input_snapshot_digest=_SHA_A,
        expected_portfolio_revision="abc1234",
        approved_content_digest=_SHA_B,
        cv_pdf_digest=_SHA_C,
        public_asset_digests={"public/cv/resume.pdf": _SHA_C},
        rendering_tool_versions={"python": "3.12", "typst": "0.14.2"},
        qa_report_digest=_SHA_D,
        evidence_classification="synthetic",
    )


def _prior_manifest(*, release_id: str = "rel_20261212_001") -> ReleaseManifestV2:
    base = ReleaseManifestV2(
        release_id=release_id,
        input_snapshot_digest=_SHA_A,
        expected_portfolio_revision="prior001",
        approved_content_digest=_SHA_B,
        cv_pdf_digest=_SHA_C,
        public_asset_digests={"public/cv/resume.pdf": _SHA_C},
        rendering_tool_versions={"python": "3.12", "typst": "0.14.2"},
        approval_identity_or_policy="owner_manual:appr_000",
        validation_results={"qa_schema_integrity": "pass"},
        deployment_identifier="dep_000",
    )
    return base.model_copy(update={"manifest_digest": compute_manifest_digest(base)})


def _live_ok(at: datetime, *, cv_sha: str = _SHA_C) -> LiveVerificationEvidence:
    return LiveVerificationEvidence(
        verified_at=at,
        site_http_status=200,
        cv_http_status=200,
        cv_live_sha256=cv_sha,
    )


def _sim_token(
    binding: CandidateApprovalBinding,
    *,
    purpose: Literal["release_approval", "deployment_authorization"],
    mode: Literal["simulation", "production"] = "simulation",
) -> AuthenticatedTransitionToken:
    digest = compute_candidate_binding_digest(binding)
    env = _AUTH.issue_receipt(
        receipt_id=f"rcpt_{purpose[:4]}_001",
        purpose=purpose,
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=binding.release_id,
        payload_digest=digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    return AuthenticatedTransitionToken(
        purpose=purpose,
        release_id=binding.release_id,
        binding_digest=digest,
        expected_payload_digest=digest,
        authority_mode=mode,
        receipt_envelope=env,
    )


def test_state_machine_covers_all_13_states_and_happy_publish_path() -> None:
    assert len(ReleaseState) == 13
    assert set(PERMITTED_TRANSITIONS) == set(ReleaseState)
    assert len(TERMINAL_STATES) == 5

    bnd = _binding()
    rec = create_draft_release(candidate_binding=bnd, created_at=_T0)
    orig_binding_digest = rec.binding_digest
    assert rec.state == ReleaseState.DRAFT
    assert rec.revision == 0

    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="evt_01",
            release_id=rec.release_id,
            expected_revision=0,
            from_state=ReleaseState.DRAFT,
            to_state=ReleaseState.VALIDATING,
            occurred_at=_T0 + timedelta(seconds=10),
            actor="job_6",
            reason="Artifacts built",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="evt_02",
            release_id=rec.release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0 + timedelta(seconds=20),
            actor="job_8",
            reason="Core QA passed",
        ),
    )
    # Missing approval token fails closed even with owner-like actor
    with pytest.raises(ReleaseError) as exc_no_appr:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="evt_03_forged",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0 + timedelta(seconds=30),
                actor="owner_manual",
                reason="forged",
            ),
            approval_authorization=None,
            receipt_authority=_AUTH,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=rec.binding_digest,
            trusted_evaluation_time=_T0 + timedelta(seconds=30),
        )
    assert exc_no_appr.value.code == "APPROVAL_AUTHORIZATION_REQUIRED"

    # Forged signature token fails closed even in simulation mode
    valid_appr_tok = _sim_token(bnd, purpose="release_approval")
    forged_env = valid_appr_tok.receipt_envelope.model_copy(update={"signature": "0" * 64})
    with pytest.raises(ReleaseError) as exc_forged_sig:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="evt_03_badsig",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0 + timedelta(seconds=30),
                actor="owner_manual",
                reason="forged sig",
            ),
            approval_authorization=valid_appr_tok.model_copy(
                update={"receipt_envelope": forged_env}
            ),
            receipt_authority=_AUTH,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=rec.binding_digest,
            trusted_evaluation_time=_T0 + timedelta(seconds=30),
        )
    assert exc_forged_sig.value.code == "APPROVAL_RECEIPT_INVALID"

    # Missing receipt_authority fails closed
    with pytest.raises(ReleaseError) as exc_no_auth:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="evt_03_noauth",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0 + timedelta(seconds=30),
                actor="owner_manual",
                reason="no authority",
            ),
            approval_authorization=valid_appr_tok,
            expected_payload_digest=rec.binding_digest,
            trusted_evaluation_time=_T0 + timedelta(seconds=30),
        )
    assert exc_no_auth.value.code == "APPROVAL_RECEIPT_VERIFIER_REQUIRED"

    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="evt_03",
            release_id=rec.release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0 + timedelta(seconds=30),
            actor="owner_manual",
            reason="Owner approved exact digest",
        ),
        approval_authorization=valid_appr_tok,
        receipt_authority=_AUTH,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=rec.binding_digest,
        trusted_evaluation_time=_T0 + timedelta(seconds=30),
    )
    # Missing deployment token fails closed
    with pytest.raises(ReleaseError) as exc_no_dep:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="evt_04_forged",
                release_id=rec.release_id,
                expected_revision=3,
                from_state=ReleaseState.APPROVED,
                to_state=ReleaseState.DEPLOYING,
                occurred_at=_T0 + timedelta(seconds=40),
                actor="job_9",
                reason="missing token",
                deployment_identifier="dep_001",
            ),
            expected_payload_digest=rec.binding_digest,
            trusted_evaluation_time=_T0 + timedelta(seconds=40),
        )
    assert exc_no_dep.value.code == "DEPLOYMENT_AUTHORIZATION_REQUIRED"

    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="evt_04",
            release_id=rec.release_id,
            expected_revision=3,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0 + timedelta(seconds=40),
            actor="job_9",
            reason="Lock acquired",
            deployment_identifier="dep_001",
            target_commit_sha="def5678",
        ),
        deployment_authorization=_sim_token(bnd, purpose="deployment_authorization"),
        receipt_authority=_AUTH,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=rec.binding_digest,
        trusted_evaluation_time=_T0 + timedelta(seconds=40),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="evt_05",
            release_id=rec.release_id,
            expected_revision=4,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=_T0 + timedelta(seconds=50),
            actor="job_9",
            reason="Deploy pushed",
        ),
    )
    t_pub = _T0 + timedelta(seconds=60)
    ev_pub = ReleaseTransitionEvent(
        event_id="evt_06",
        release_id=rec.release_id,
        expected_revision=5,
        from_state=ReleaseState.VERIFYING,
        to_state=ReleaseState.PUBLISHED,
        occurred_at=t_pub,
        actor="job_9",
        reason="Live HTTP 200 verified",
        live_verification_evidence=_live_ok(t_pub),
    )
    dep_evidence = DeploymentVerificationEvidence(
        release_id=rec.release_id,
        binding_digest=rec.binding_digest,
        expected_source_revision=bnd.expected_portfolio_revision,
        deployment_target="portfolio_synth",
        target_commit_sha="def5678",
        deployment_identifier="dep_001",
        expected_content_digest=bnd.approved_content_digest,
        observed_content_digest=bnd.approved_content_digest,
        expected_cv_sha256=bnd.cv_pdf_digest,
        observed_cv_sha256=bnd.cv_pdf_digest,
        observed_artifact_digests=dict(bnd.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=t_pub,
        evidence_classification="synthetic",
        verifier_id="synth_dep_verifier",
    )
    dep_ev_digest = compute_deployment_verification_digest(dep_evidence)
    vr_env = _AUTH.issue_receipt(
        receipt_id="rcpt_vr_sm_001",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rec.release_id,
        payload_digest=dep_ev_digest,
        evidence_classification="synthetic",
        issued_at=t_pub,
        expires_at=t_pub + timedelta(hours=1),
    )
    rec = transition_release_state(
        rec,
        ev_pub,
        receipt_authority=_AUTH,
        expected_issuer_id=_ISSUER,
        trusted_evaluation_time=t_pub,
        deployment_verification_evidence=dep_evidence,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id="synth_dep_verifier"),
        verification_receipt_envelope=vr_env,
        expected_deployment_target="portfolio_synth",
        allow_synthetic_deployment_evidence=True,
    )
    assert rec.state == ReleaseState.PUBLISHED
    assert rec.revision == 6
    assert len(rec.audit_history) == 6
    assert rec.binding_digest == orig_binding_digest
    assert rec.deployment_record.deployment_identifier == "dep_001"

    # Exact duplicate event replay is strictly idempotent
    replay = transition_release_state(rec, ev_pub)
    assert replay == rec

    # Same event_id with conflicting payload fails closed (FIX-006)
    with pytest.raises(ReleaseError) as exc_conf:
        transition_release_state(
            rec,
            ev_pub.model_copy(update={"reason": "Conflicting replay"}),
        )
    assert exc_conf.value.code == "CONFLICTING_EVENT_REPLAY"

    # Terminal state rejects further transitions
    with pytest.raises(ReleaseError) as exc:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="evt_07",
                release_id=rec.release_id,
                expected_revision=6,
                from_state=ReleaseState.PUBLISHED,
                to_state=ReleaseState.ROLLING_BACK,
                occurred_at=t_pub + timedelta(seconds=10),
                actor="job_11",
                reason="Attempt out of terminal",
            ),
        )
    assert exc.value.code == "RELEASE_TERMINAL_STATE"


def test_rollback_manual_recovery_and_prior_release_integrity() -> None:
    bnd = _binding()
    rec = create_draft_release(candidate_binding=bnd, created_at=_T0)
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e1",
            release_id=rec.release_id,
            expected_revision=0,
            from_state=ReleaseState.DRAFT,
            to_state=ReleaseState.VALIDATING,
            occurred_at=_T0,
            actor="job_6",
            reason="start",
        ),
    )
    # VALIDATING -> APPROVED unconditionally blocked while OQ-07 unresolved
    with pytest.raises(ReleaseError) as exc_auto:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="e2_auto",
                release_id=rec.release_id,
                expected_revision=1,
                from_state=ReleaseState.VALIDATING,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0 + timedelta(seconds=1),
                actor="job_8",
                reason="auto",
            ),
        )
    assert exc_auto.value.code == "MANUAL_APPROVAL_REQUIRED"

    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e2_await",
            release_id=rec.release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0 + timedelta(seconds=1),
            actor="job_8",
            reason="await",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e2_app",
            release_id=rec.release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0 + timedelta(seconds=2),
            actor="owner",
            reason="approved",
        ),
        approval_authorization=_sim_token(bnd, purpose="release_approval"),
        receipt_authority=_AUTH,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=rec.binding_digest,
        trusted_evaluation_time=_T0 + timedelta(seconds=2),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e3",
            release_id=rec.release_id,
            expected_revision=3,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0 + timedelta(seconds=3),
            actor="job_9",
            reason="deploy",
            deployment_identifier="dep_002",
        ),
        deployment_authorization=_sim_token(bnd, purpose="deployment_authorization"),
        receipt_authority=_AUTH,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=rec.binding_digest,
        trusted_evaluation_time=_T0 + timedelta(seconds=3),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e4",
            release_id=rec.release_id,
            expected_revision=4,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0 + timedelta(seconds=4),
            actor="job_11",
            reason="deploy error",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e5",
            release_id=rec.release_id,
            expected_revision=5,
            from_state=ReleaseState.ROLLING_BACK,
            to_state=ReleaseState.RECOVERY_REQUIRED,
            occurred_at=_T0 + timedelta(seconds=5),
            actor="job_11",
            reason="rollback failed",
        ),
    )
    with pytest.raises(ReleaseError) as exc_mr:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="e6_none",
                release_id=rec.release_id,
                expected_revision=6,
                from_state=ReleaseState.RECOVERY_REQUIRED,
                to_state=ReleaseState.RESTORED,
                occurred_at=_T0 + timedelta(seconds=6),
                actor="owner",
                reason="restore",
            ),
        )
    assert exc_mr.value.code == "RECOVERY_CONTEXT_REQUIRED"

    prior = _prior_manifest()
    # Revoked prior content rejected
    with pytest.raises(ReleaseError) as exc_revoked:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="e6_rev",
                release_id=rec.release_id,
                expected_revision=6,
                from_state=ReleaseState.RECOVERY_REQUIRED,
                to_state=ReleaseState.RESTORED,
                occurred_at=_T0 + timedelta(seconds=6),
                actor="owner",
                reason="restore revoked",
            ),
            recovery_context=RecoveryVerificationContext(
                operator="owner",
                incident_reference="inc_001",
                prior_release_id=prior.release_id,
                prior_manifest=prior,
                prior_content_still_public_authorized=False,
                live_verification_evidence=_live_ok(_T0 + timedelta(seconds=6)),
                evaluation_time=_T0 + timedelta(seconds=6),
            ),
        )
    assert exc_revoked.value.code == "PRIOR_CONTENT_REVOKED"

    # Tampered prior manifest rejected
    with pytest.raises(ReleaseError) as exc_pm:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="e6_pm",
                release_id=rec.release_id,
                expected_revision=6,
                from_state=ReleaseState.RECOVERY_REQUIRED,
                to_state=ReleaseState.RESTORED,
                occurred_at=_T0 + timedelta(seconds=6),
                actor="owner",
                reason="tampered prior",
            ),
            recovery_context=RecoveryVerificationContext(
                operator="owner",
                incident_reference="inc_001",
                prior_release_id=prior.release_id,
                prior_manifest=prior.model_copy(update={"manifest_digest": _SHA_A}),
                prior_content_still_public_authorized=True,
                live_verification_evidence=_live_ok(_T0 + timedelta(seconds=6)),
                evaluation_time=_T0 + timedelta(seconds=6),
            ),
        )
    assert exc_pm.value.code == "PRIOR_MANIFEST_INVALID"

    # Wrong live CV digest despite HTTP 200 rejected
    with pytest.raises(ReleaseError) as exc_cv:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="e6_cv",
                release_id=rec.release_id,
                expected_revision=6,
                from_state=ReleaseState.RECOVERY_REQUIRED,
                to_state=ReleaseState.RESTORED,
                occurred_at=_T0 + timedelta(seconds=6),
                actor="owner",
                reason="wrong cv",
            ),
            recovery_context=RecoveryVerificationContext(
                operator="owner",
                incident_reference="inc_001",
                prior_release_id=prior.release_id,
                prior_manifest=prior,
                prior_content_still_public_authorized=True,
                live_verification_evidence=_live_ok(_T0 + timedelta(seconds=6), cv_sha=_SHA_A),
                evaluation_time=_T0 + timedelta(seconds=6),
            ),
        )
    assert exc_cv.value.code == "PRIOR_CV_DIGEST_MISMATCH"

    # Stale recovery verification rejected
    with pytest.raises(ReleaseError) as exc_stale:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="e6_stale",
                release_id=rec.release_id,
                expected_revision=6,
                from_state=ReleaseState.RECOVERY_REQUIRED,
                to_state=ReleaseState.RESTORED,
                occurred_at=_T0 + timedelta(seconds=6),
                actor="owner",
                reason="stale",
            ),
            trusted_evaluation_time=_T0,
            recovery_context=RecoveryVerificationContext(
                operator="owner",
                incident_reference="inc_001",
                prior_release_id=prior.release_id,
                prior_manifest=prior,
                prior_content_still_public_authorized=True,
                live_verification_evidence=_live_ok(_T0 - timedelta(hours=48)),
                evaluation_time=_T0,
            ),
        )
    assert exc_stale.value.code == "RECOVERY_VERIFICATION_STALE"

    # Valid manual recovery succeeds
    prior_bnd = _binding(release_id=prior.release_id).model_copy(
        update={
            "previous_release_id": None,
            "expected_portfolio_revision": prior.expected_portfolio_revision,
        }
    )
    t_rec = _T0 + timedelta(seconds=6)
    rec_ev_ok = RecoveryVerificationEvidence(
        failing_release_id=rec.release_id,
        prior_release_id=prior.release_id,
        prior_binding_digest=compute_candidate_binding_digest(prior_bnd),
        prior_manifest_digest=prior.manifest_digest or _SHA_A,
        incident_reference="inc_001",
        deployment_target="portfolio_synth",
        target_commit_sha="prior_commit_001",
        deployment_identifier="dep_000",
        observed_content_digest=prior.approved_content_digest,
        observed_cv_sha256=prior.cv_pdf_digest or _SHA_C,
        observed_artifact_digests=dict(prior.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=t_rec,
        evidence_classification="synthetic",
        verifier_id="synth_rec_verifier",
    )
    ev_rec_ok = ReleaseTransitionEvent(
        event_id="e6_ok",
        release_id=rec.release_id,
        expected_revision=6,
        from_state=ReleaseState.RECOVERY_REQUIRED,
        to_state=ReleaseState.RESTORED,
        occurred_at=t_rec,
        actor="owner",
        reason="manual restore verified",
    )
    rec_payload_dig = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id=rec.release_id,
            prior_release_id=prior.release_id,
            prior_binding_digest=compute_candidate_binding_digest(prior_bnd),
            prior_manifest_digest=prior.manifest_digest or _SHA_A,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev_ok),
            event_digest=compute_event_payload_digest(ev_rec_ok),
            expected_lifecycle_revision=rec.revision,
            incident_reference="inc_001",
            deployment_target="portfolio_synth",
            deployment_identifier="dep_000",
            target_commit_sha="prior_commit_001",
        )
    )
    rec_env_ok = _AUTH.issue_receipt(
        receipt_id="rcpt_rec_sm_001",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rec.release_id,
        payload_digest=rec_payload_dig,
        evidence_classification="synthetic",
        issued_at=t_rec,
        expires_at=t_rec + timedelta(hours=1),
    )
    rec = transition_release_state(
        rec,
        ev_rec_ok,
        receipt_authority=_AUTH,
        expected_issuer_id=_ISSUER,
        trusted_evaluation_time=t_rec,
        recovery_context=RecoveryVerificationContext(
            operator="owner",
            incident_reference="inc_001",
            prior_release_id=prior.release_id,
            prior_manifest=prior,
            prior_binding=prior_bnd,
            prior_content_still_public_authorized=True,
            live_verification_evidence=_live_ok(t_rec),
            evaluation_time=t_rec,
            deployment_target="portfolio_synth",
            target_commit_sha="prior_commit_001",
            deployment_identifier="dep_000",
            recovery_verification_evidence=rec_ev_ok,
            recovery_receipt_envelope=rec_env_ok,
        ),
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id="synth_rec_verifier"),
        prior_content_auth=_AllowPriorAuth(),
        allow_synthetic_deployment_evidence=True,
    )
    assert rec.state == ReleaseState.RESTORED


def test_illegal_stale_timestamp_and_precondition_rejections() -> None:
    bnd = _binding()
    rec = create_draft_release(candidate_binding=bnd, created_at=_T0)

    # Tampered binding_digest via model_copy fails closed
    with pytest.raises(ReleaseError) as exc_tamp:
        transition_release_state(
            rec.model_copy(update={"binding_digest": _SHA_A}),
            ReleaseTransitionEvent(
                event_id="t1",
                release_id=rec.release_id,
                expected_revision=0,
                from_state=ReleaseState.DRAFT,
                to_state=ReleaseState.VALIDATING,
                occurred_at=_T0,
                actor="job_6",
                reason="tampered",
            ),
        )
    assert exc_tamp.value.code == "CANDIDATE_BINDING_TAMPERED"

    # Release ID mismatch
    with pytest.raises(ReleaseError) as exc_id:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="x1",
                release_id="rel_other_001",
                expected_revision=0,
                from_state=ReleaseState.DRAFT,
                to_state=ReleaseState.VALIDATING,
                occurred_at=_T0,
                actor="job_6",
                reason="wrong id",
            ),
        )
    assert exc_id.value.code == "RELEASE_ID_MISMATCH"

    # Stale revision
    with pytest.raises(ReleaseError) as exc_rev:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="x2",
                release_id=rec.release_id,
                expected_revision=9,
                from_state=ReleaseState.DRAFT,
                to_state=ReleaseState.VALIDATING,
                occurred_at=_T0,
                actor="job_6",
                reason="stale",
            ),
        )
    assert exc_rev.value.code == "STALE_RELEASE_REVISION"

    # from_state mismatch
    with pytest.raises(ReleaseError) as exc_from:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="x3",
                release_id=rec.release_id,
                expected_revision=0,
                from_state=ReleaseState.APPROVED,
                to_state=ReleaseState.DEPLOYING,
                occurred_at=_T0,
                actor="job_9",
                reason="bad from",
            ),
        )
    assert exc_from.value.code == "RELEASE_FROM_STATE_MISMATCH"

    # Illegal transition DRAFT -> PUBLISHED
    with pytest.raises(ReleaseError) as exc_ill:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="x4",
                release_id=rec.release_id,
                expected_revision=0,
                from_state=ReleaseState.DRAFT,
                to_state=ReleaseState.PUBLISHED,
                occurred_at=_T0,
                actor="job_9",
                reason="skip",
            ),
        )
    assert exc_ill.value.code == "ILLEGAL_RELEASE_TRANSITION"

    # Timestamp regression
    with pytest.raises(ReleaseError) as exc_ts:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="x5",
                release_id=rec.release_id,
                expected_revision=0,
                from_state=ReleaseState.DRAFT,
                to_state=ReleaseState.VALIDATING,
                occurred_at=_T0 - timedelta(seconds=1),
                actor="job_6",
                reason="clock skew",
            ),
        )
    assert exc_ts.value.code == "RELEASE_TIMESTAMP_REGRESSION"

    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="ok1",
            release_id=rec.release_id,
            expected_revision=0,
            from_state=ReleaseState.DRAFT,
            to_state=ReleaseState.VALIDATING,
            occurred_at=_T0,
            actor="job_6",
            reason="validate",
        ),
    )
    rec_await = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="ok2",
            release_id=rec.release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0,
            actor="job_8",
            reason="await",
        ),
    )
    with pytest.raises(ReleaseError) as exc_sup:
        transition_release_state(
            rec_await,
            ReleaseTransitionEvent(
                event_id="ok3_bad",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.SUPERSEDED,
                occurred_at=_T0,
                actor="job_10",
                reason="missing target",
            ),
        )
    assert exc_sup.value.code == "SUPERSEDED_BY_REQUIRED"

    rec_sup = transition_release_state(
        rec_await,
        ReleaseTransitionEvent(
            event_id="ok3_sup",
            release_id=rec.release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.SUPERSEDED,
            occurred_at=_T0,
            actor="job_10",
            reason="newer run",
            superseded_by="rel_20261223_001",
        ),
    )
    assert rec_sup.state == ReleaseState.SUPERSEDED
    assert rec_sup.superseded_by == "rel_20261223_001"

    # Production approval token rejected in Part 2A
    with pytest.raises(ReleaseError) as exc_prod_appr:
        transition_release_state(
            rec_await,
            ReleaseTransitionEvent(
                event_id="ok3_prod",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0,
                actor="owner",
                reason="prod blocked",
            ),
            approval_authorization=_sim_token(bnd, purpose="release_approval", mode="production"),
            expected_payload_digest=rec_await.binding_digest,
            trusted_evaluation_time=_T0,
        )
    assert exc_prod_appr.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    rec_app = transition_release_state(
        rec_await,
        ReleaseTransitionEvent(
            event_id="ok3_app",
            release_id=rec.release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="approved",
        ),
        approval_authorization=_sim_token(bnd, purpose="release_approval"),
        receipt_authority=_AUTH,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=rec_await.binding_digest,
        trusted_evaluation_time=_T0,
    )
    # Production deployment token rejected in Part 2A
    with pytest.raises(ReleaseError) as exc_prod_dep:
        transition_release_state(
            rec_app,
            ReleaseTransitionEvent(
                event_id="ok4_prod",
                release_id=rec.release_id,
                expected_revision=3,
                from_state=ReleaseState.APPROVED,
                to_state=ReleaseState.DEPLOYING,
                occurred_at=_T0,
                actor="job_9",
                reason="prod deploy blocked",
                deployment_identifier="dep_003",
            ),
            deployment_authorization=_sim_token(
                bnd, purpose="deployment_authorization", mode="production"
            ),
            expected_payload_digest=rec_app.binding_digest,
            trusted_evaluation_time=_T0,
        )
    assert exc_prod_dep.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    with pytest.raises(ReleaseError) as exc_dep:
        transition_release_state(
            rec_app,
            ReleaseTransitionEvent(
                event_id="ok4_bad",
                release_id=rec.release_id,
                expected_revision=3,
                from_state=ReleaseState.APPROVED,
                to_state=ReleaseState.DEPLOYING,
                occurred_at=_T0,
                actor="job_9",
                reason="missing deploy id",
            ),
            deployment_authorization=_sim_token(bnd, purpose="deployment_authorization"),
            receipt_authority=_AUTH,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=rec_app.binding_digest,
            trusted_evaluation_time=_T0,
        )
    assert exc_dep.value.code == "DEPLOYMENT_ID_REQUIRED"

    rec_ver = transition_release_state(
        transition_release_state(
            rec_app,
            ReleaseTransitionEvent(
                event_id="ok4_dep",
                release_id=rec.release_id,
                expected_revision=3,
                from_state=ReleaseState.APPROVED,
                to_state=ReleaseState.DEPLOYING,
                occurred_at=_T0,
                actor="job_9",
                reason="deploy",
                deployment_identifier="dep_003",
            ),
            deployment_authorization=_sim_token(bnd, purpose="deployment_authorization"),
            receipt_authority=_AUTH,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=rec_app.binding_digest,
            trusted_evaluation_time=_T0,
        ),
        ReleaseTransitionEvent(
            event_id="ok5_ver",
            release_id=rec.release_id,
            expected_revision=4,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=_T0,
            actor="job_9",
            reason="verify",
        ),
    )
    with pytest.raises(ReleaseError) as exc_pub_none:
        transition_release_state(
            rec_ver,
            ReleaseTransitionEvent(
                event_id="ok6_none",
                release_id=rec.release_id,
                expected_revision=5,
                from_state=ReleaseState.VERIFYING,
                to_state=ReleaseState.PUBLISHED,
                occurred_at=_T0,
                actor="job_9",
                reason="no evidence",
            ),
        )
    assert exc_pub_none.value.code == "LIVE_VERIFICATION_REQUIRED"

    with pytest.raises(ReleaseError) as exc_pub_http:
        transition_release_state(
            rec_ver,
            ReleaseTransitionEvent(
                event_id="ok6_http",
                release_id=rec.release_id,
                expected_revision=5,
                from_state=ReleaseState.VERIFYING,
                to_state=ReleaseState.PUBLISHED,
                occurred_at=_T0,
                actor="job_9",
                reason="bad http",
                live_verification_evidence=LiveVerificationEvidence(
                    verified_at=_T0,
                    site_http_status=500,
                    cv_http_status=200,
                    cv_live_sha256=_SHA_C,
                ),
            ),
        )
    assert exc_pub_http.value.code == "LIVE_VERIFICATION_HTTP_NOT_200"

    with pytest.raises(ReleaseError) as exc_pub_sha:
        transition_release_state(
            rec_ver,
            ReleaseTransitionEvent(
                event_id="ok6_sha",
                release_id=rec.release_id,
                expected_revision=5,
                from_state=ReleaseState.VERIFYING,
                to_state=ReleaseState.PUBLISHED,
                occurred_at=_T0,
                actor="job_9",
                reason="bad cv sha",
                live_verification_evidence=_live_ok(_T0, cv_sha=_SHA_A),
            ),
        )
    assert exc_pub_sha.value.code == "LIVE_CV_DIGEST_MISMATCH"
