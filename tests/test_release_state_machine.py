"""Tests for the 13-state release lifecycle state machine (`MOD-08`, `T-702` Part 1)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from careeros.errors import ReleaseError
from careeros.release.models import (
    PERMITTED_TRANSITIONS,
    TERMINAL_STATES,
    CandidateApprovalBinding,
    LiveVerificationEvidence,
    ReleaseState,
)
from careeros.release.state_machine import (
    ManualRecoveryContext,
    ReleaseTransitionEvent,
    create_draft_release,
    transition_release_state,
)

_T0 = datetime(2026, 12, 22, 1, 0, tzinfo=UTC)
_SHA_A = f"sha256:{'a' * 64}"
_SHA_B = f"sha256:{'b' * 64}"
_SHA_C = f"sha256:{'c' * 64}"
_SHA_D = f"sha256:{'d' * 64}"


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


def _live_ok(at: datetime, *, cv_sha: str = _SHA_C) -> LiveVerificationEvidence:
    return LiveVerificationEvidence(
        verified_at=at,
        site_http_status=200,
        cv_http_status=200,
        cv_live_sha256=cv_sha,
    )


def test_state_machine_covers_all_13_states_and_happy_publish_path() -> None:
    assert len(ReleaseState) == 13
    assert set(PERMITTED_TRANSITIONS) == set(ReleaseState)
    assert len(TERMINAL_STATES) == 5

    rec = create_draft_release(candidate_binding=_binding(), created_at=_T0)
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
    )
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
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="evt_06",
            release_id=rec.release_id,
            expected_revision=5,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.PUBLISHED,
            occurred_at=t_pub,
            actor="job_9",
            reason="Live HTTP 200 verified",
            live_verification_evidence=_live_ok(t_pub),
        ),
    )
    assert rec.state == ReleaseState.PUBLISHED
    assert rec.revision == 6
    assert len(rec.audit_history) == 6
    assert rec.binding_digest == orig_binding_digest
    assert rec.deployment_record.deployment_identifier == "dep_001"

    # Duplicate event is strictly idempotent
    replay = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="evt_06",
            release_id=rec.release_id,
            expected_revision=5,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.PUBLISHED,
            occurred_at=t_pub,
            actor="job_9",
            reason="Replay",
        ),
    )
    assert replay == rec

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


def test_rollback_manual_recovery_and_terminal_branches() -> None:
    rec = create_draft_release(candidate_binding=_binding(), created_at=_T0)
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
    # VALIDATING -> APPROVED blocked by default (OQ-07)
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

    # Authorized auto-publish path -> DEPLOYING -> ROLLING_BACK -> RECOVERY_REQUIRED -> RESTORED
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e2",
            release_id=rec.release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0 + timedelta(seconds=1),
            actor="policy",
            reason="auto allowed",
        ),
        auto_publish_authorized=True,
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e3",
            release_id=rec.release_id,
            expected_revision=2,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0 + timedelta(seconds=2),
            actor="job_9",
            reason="deploy",
            deployment_identifier="dep_002",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e4",
            release_id=rec.release_id,
            expected_revision=3,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0 + timedelta(seconds=3),
            actor="job_11",
            reason="deploy error",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e5",
            release_id=rec.release_id,
            expected_revision=4,
            from_state=ReleaseState.ROLLING_BACK,
            to_state=ReleaseState.RECOVERY_REQUIRED,
            occurred_at=_T0 + timedelta(seconds=4),
            actor="job_11",
            reason="rollback failed",
        ),
    )
    with pytest.raises(ReleaseError) as exc_mr:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="e6",
                release_id=rec.release_id,
                expected_revision=5,
                from_state=ReleaseState.RECOVERY_REQUIRED,
                to_state=ReleaseState.RESTORED,
                occurred_at=_T0 + timedelta(seconds=5),
                actor="owner",
                reason="restore",
            ),
        )
    assert exc_mr.value.code == "MANUAL_RECOVERY_REQUIRED"

    bad_ctx = ManualRecoveryContext(
        operator="owner",
        incident_reference="inc_001",
        live_verification_evidence=LiveVerificationEvidence(
            verified_at=_T0 + timedelta(seconds=5),
            site_http_status=503,
            cv_http_status=200,
            cv_live_sha256=_SHA_C,
        ),
    )
    with pytest.raises(ReleaseError) as exc_bad_rec:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="e6_bad",
                release_id=rec.release_id,
                expected_revision=5,
                from_state=ReleaseState.RECOVERY_REQUIRED,
                to_state=ReleaseState.RESTORED,
                occurred_at=_T0 + timedelta(seconds=5),
                actor="owner",
                reason="restore",
            ),
            manual_recovery=bad_ctx,
        )
    assert exc_bad_rec.value.code == "RECOVERY_VERIFICATION_FAILED"

    good_ctx = ManualRecoveryContext(
        operator="owner",
        incident_reference="inc_001",
        live_verification_evidence=_live_ok(_T0 + timedelta(seconds=6)),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="e6_ok",
            release_id=rec.release_id,
            expected_revision=5,
            from_state=ReleaseState.RECOVERY_REQUIRED,
            to_state=ReleaseState.RESTORED,
            occurred_at=_T0 + timedelta(seconds=6),
            actor="owner",
            reason="manual restore verified",
        ),
        manual_recovery=good_ctx,
    )
    assert rec.state == ReleaseState.RESTORED


def test_illegal_stale_timestamp_and_precondition_rejections() -> None:
    rec = create_draft_release(candidate_binding=_binding(), created_at=_T0)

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

    # Move through VALIDATING -> AWAITING_APPROVAL -> check SUPERSEDED / DEPLOYING / PUBLISHED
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
    )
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
