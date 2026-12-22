"""Adversarial tests Groups A-M for the atomic deployment adapter (`T-702` Part 2B, `015-C2`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from careeros.errors import ReleaseError, StaleRevisionError, StorageError
from careeros.portfolio.models import PortfolioContent
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QAGateResult,
    QAGateStatus,
    QAReport,
    QAReportBindings,
    QAStatus,
    compute_qa_report_digest,
)
from careeros.release.approval import (
    AuthorizationPayloadContext,
    ReleaseApprovalSubmission,
    compute_approval_digest,
    compute_authorization_payload_digest,
)
from careeros.release.deployment import (
    AmbiguousTransportError,
    DeploymentTargetConfig,
    DisabledProductionDeploymentTransport,
    SyntheticGitDeploymentTransport,
    build_deployment_plan,
    compute_deterministic_commit_sha,
    execute_atomic_deployment,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_manifest_digest,
)
from careeros.release.persistence import AuthenticatedReleasePersistence
from careeros.release.receipts import (
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
    SigningKeyPolicy,
)
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    ReleaseLifecycleRecord,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import (
    InMemoryReleaseStorage,
    ReleaseStoreSnapshot,
    build_release_store_snapshot,
)

_T0 = datetime(2026, 12, 23, 2, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%c2\n%%EOF\n"
_PORTFOLIO = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO.compute_digest()
_SNAP_SHA = f"sha256:{'2' * 64}"
_BASE_SHA = "a" * 40
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_REPO = "owner-synth/portfolio-synth"
_BRANCH = "main"
_TARGET = "portfolio_synth"
_DEP_ID = "dep_c2_001"
_QA_EXEC_ID = "exec_c2_001"
_POLICY_VER = "2.0.0"
_KEY = b"synthetic-32-byte-signing-key-c2-7777"
_ISSUER = "synth_ci_c2"


def _auth() -> HmacReceiptAuthority:
    return HmacReceiptAuthority(
        {"k1": _KEY},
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


def _qa_digest() -> str:
    gates = [QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_CORE_GATE_IDS]
    gates.extend(
        QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_BROWSER_GATE_IDS
    )
    bindings = QAReportBindings(
        snapshot_digest=_SNAP_SHA,
        source_revision=_BASE_SHA,
        portfolio_content_digest=_CONTENT_CANON_SHA,
        public_cv_pdf_digest=_CV_SHA,
    )
    digest = compute_qa_report_digest(
        schema_version="1.0.0",
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=bindings,
        gates=gates,
    )
    return QAReport(
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=bindings,
        gates=gates,
        report_digest=digest,
        evaluated_at=_T0,
    ).report_digest


def _target_config() -> DeploymentTargetConfig:
    return DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH}),
        max_retries=2,
    )


def _artifacts() -> dict[str, bytes]:
    return {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES}


def _approved_store(
    release_id: str,
    auth: HmacReceiptAuthority,
) -> tuple[
    AuthenticatedReleasePersistence,
    ReleaseLifecycleRecord,
    ReleaseManifestV2,
    ReleaseApprovalSubmission,
    AuthenticatedReceiptEnvelope,
    AuthenticatedReceiptEnvelope,
]:
    bnd = CandidateApprovalBinding(
        release_id=release_id,
        input_snapshot_digest=_SNAP_SHA,
        expected_portfolio_revision=_BASE_SHA,
        approved_content_digest=_CONTENT_CANON_SHA,
        cv_pdf_digest=_CV_SHA,
        public_asset_digests={_CV_PATH: _CV_SHA, _CONTENT_PATH: _CONTENT_RAW_SHA},
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=_qa_digest(),
        evidence_classification="synthetic",
    )
    base_man = ReleaseManifestV2(
        release_id=release_id,
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=bnd.public_asset_digests,
        rendering_tool_versions=bnd.rendering_tool_versions,
        validation_results={"qa_schema_integrity": "pass"},
    )
    man = base_man.model_copy(update={"manifest_digest": compute_manifest_digest(base_man)})
    appr = ReleaseApprovalSubmission(
        approval_id=f"appr_{release_id.removeprefix('rel_')}",
        release_id=release_id,
        approver="owner_real",
        decision="approved",
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=bnd.public_asset_digests,
        qa_report_digest=bnd.qa_report_digest,
        approved_at=_T0,
        evidence_classification="synthetic",
    )
    rec = create_draft_release(candidate_binding=bnd, created_at=_T0)
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{release_id}_e1",
            release_id=release_id,
            expected_revision=0,
            from_state=ReleaseState.DRAFT,
            to_state=ReleaseState.VALIDATING,
            occurred_at=_T0,
            actor="job_6",
            reason="validate",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{release_id}_e2",
            release_id=release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0,
            actor="job_8",
            reason="await",
        ),
    )
    b_dig = compute_candidate_binding_digest(bnd)
    ev_appr = ReleaseTransitionEvent(
        event_id=f"{release_id}_e3",
        release_id=release_id,
        expected_revision=2,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        occurred_at=_T0,
        actor="owner_real",
        reason="approve",
    )
    appr_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="release_approval",
            release_id=release_id,
            binding_digest=b_dig,
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            qa_report_digest=bnd.qa_report_digest,
            qa_receipt_execution_id=_QA_EXEC_ID,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            expected_lifecycle_revision=2,
            expected_portfolio_revision=_BASE_SHA,
            event_digest=compute_event_payload_digest(ev_appr),
            policy_version=_POLICY_VER,
        )
    )
    appr_env = auth.issue_receipt(
        receipt_id=f"rcpt_a_{release_id.removeprefix('rel_')}",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=release_id,
        payload_digest=appr_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    approved = transition_release_state(
        rec,
        ev_appr,
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=release_id,
            binding_digest=b_dig,
            expected_payload_digest=appr_dig,
            authority_mode="simulation",
            receipt_envelope=appr_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=appr_dig,
        trusted_evaluation_time=_T0,
    )
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id=release_id,
            manifests={release_id: man},
            lifecycles={release_id: approved},
            approvals={appr.approval_id: appr},
            receipts={appr_env.receipt_id: appr_env},
        )
    )
    persistence = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    cfg = _target_config()
    commit_msg = f"release({release_id}): content-only update [{_DEP_ID}]"
    planned_sha = compute_deterministic_commit_sha(
        parent_sha=_BASE_SHA,
        files=_artifacts(),
        commit_message=commit_msg,
    )
    ev_dep = ReleaseTransitionEvent(
        event_id=f"{release_id}_e4",
        release_id=release_id,
        expected_revision=approved.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=_T0,
        actor="job_9",
        reason=f"Authorized atomic deployment {_DEP_ID}",
        deployment_target=_TARGET,
        deployment_identifier=_DEP_ID,
        target_commit_sha=planned_sha,
    )
    dep_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="deployment_authorization",
            release_id=release_id,
            binding_digest=b_dig,
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            approval_receipt_id=appr_env.receipt_id,
            qa_report_digest=bnd.qa_report_digest,
            qa_receipt_execution_id=_QA_EXEC_ID,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            expected_lifecycle_revision=approved.revision,
            expected_portfolio_revision=_BASE_SHA,
            deployment_target=cfg.deployment_target,
            deployment_identifier=_DEP_ID,
            event_digest=compute_event_payload_digest(ev_dep),
            policy_version=_POLICY_VER,
        )
    )
    dep_env = auth.issue_receipt(
        receipt_id=f"rcpt_d_{release_id.removeprefix('rel_')}",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=release_id,
        payload_digest=dep_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    return persistence, approved, man, appr, appr_env, dep_env


def _transport(
    *,
    head: str = _BASE_SHA,
    fail_transient_count: int = 0,
    ambiguous_after_write: bool = False,
) -> SyntheticGitDeploymentTransport:
    return SyntheticGitDeploymentTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=head,
        initial_files={
            "index.html": b"<html>existing layout</html>",
            "styles/main.css": b"body { color: #111; }",
            _CV_PATH: b"%PDF-1.4\n%old\n%%EOF\n",
            _CONTENT_PATH: b"{}",
        },
        fail_transient_count=fail_transient_count,
        ambiguous_after_write=ambiguous_after_write,
    )


def test_group_a_k_l_valid_atomic_deploy_preserves_files_and_stops_verifying() -> None:
    auth = _auth()
    persistence, approved, _, appr, appr_env, dep_env = _approved_store("rel_c2_001", auth)
    transport = _transport()
    result = execute_atomic_deployment(
        persistence=persistence,
        transport=transport,
        target_config=_target_config(),
        release_id="rel_c2_001",
        approval_id=appr.approval_id,
        approval_receipt_id=appr_env.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        deployment_identifier=_DEP_ID,
        artifact_bytes=_artifacts(),
        deploy_event_id="rel_c2_001_e4",
        verify_event_id="rel_c2_001_e5",
        actor="job_9",
        deploy_authorization_envelope=dep_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        for_production=False,
    )
    assert result.status == "applied"
    assert result.persisted_state == ReleaseState.VERIFYING
    assert result.attempts_used == 1
    assert result.transport_kind == "synthetic"
    assert result.hosting_atomicity_verified is False
    assert transport.write_calls == 1
    # Group K: unrelated files preserved verbatim
    assert transport.read_file(result.target_commit_sha, "index.html") == (
        b"<html>existing layout</html>"
    )
    assert transport.read_file(result.target_commit_sha, "styles/main.css") == (
        b"body { color: #111; }"
    )
    assert transport.read_file(result.target_commit_sha, _CV_PATH) == _CV_BYTES
    # Group L: never prematurely PUBLISHED and last_verified_release_id unchanged
    snap = persistence.load_snapshot()
    assert snap.lifecycles["rel_c2_001"].state == ReleaseState.VERIFYING
    assert snap.last_verified_release_id is None
    assert snap.lifecycles["rel_c2_001"].deployment_record.target_commit_sha == (
        result.target_commit_sha
    )


def test_group_b_c_e_plan_safety_and_target_conflicts() -> None:
    auth = _auth()
    _, approved, _, _, _, _ = _approved_store("rel_c2_plan", auth)
    bnd = approved.candidate_binding
    cfg = _target_config()
    existing = frozenset({"index.html", _CV_PATH, _CONTENT_PATH})

    # Stale target revision
    with pytest.raises(StaleRevisionError):
        build_deployment_plan(
            binding=bnd,
            target_config=cfg,
            deployment_identifier=_DEP_ID,
            current_head_sha="b" * 40,
            existing_tree_paths=existing,
            artifact_bytes=_artifacts(),
        )
    # Missing deployment_identifier
    with pytest.raises(ReleaseError) as exc_id:
        build_deployment_plan(
            binding=bnd,
            target_config=cfg,
            deployment_identifier="  ",
            current_head_sha=_BASE_SHA,
            existing_tree_paths=existing,
            artifact_bytes=_artifacts(),
        )
    assert exc_id.value.code == "DEPLOYMENT_ID_REQUIRED"
    # Unexpected artifact
    with pytest.raises(ReleaseError) as exc_inv:
        build_deployment_plan(
            binding=bnd,
            target_config=cfg,
            deployment_identifier=_DEP_ID,
            current_head_sha=_BASE_SHA,
            existing_tree_paths=existing,
            artifact_bytes={**_artifacts(), "public/extra.txt": b"evil"},
        )
    assert exc_inv.value.code == "DEPLOYMENT_ARTIFACT_INVALID"
    # Out-of-scope path not in allowed_content_paths
    with pytest.raises(ReleaseError) as exc_na:
        build_deployment_plan(
            binding=bnd,
            target_config=cfg.model_copy(update={"allowed_content_paths": frozenset({_CV_PATH})}),
            deployment_identifier=_DEP_ID,
            current_head_sha=_BASE_SHA,
            existing_tree_paths=existing,
            artifact_bytes=_artifacts(),
        )
    assert exc_na.value.code == "DEPLOYMENT_PATH_NOT_ALLOWED"
    # Forbidden sensitive path token
    sens_path = "public/secrets.json"
    sens_sha = f"sha256:{hashlib.sha256(b'x').hexdigest()}"
    sens_bnd = bnd.model_copy(update={"public_asset_digests": {sens_path: sens_sha}})
    with pytest.raises(ReleaseError) as exc_forb:
        build_deployment_plan(
            binding=sens_bnd,
            target_config=cfg.model_copy(update={"allowed_content_paths": frozenset({sens_path})}),
            deployment_identifier=_DEP_ID,
            current_head_sha=_BASE_SHA,
            existing_tree_paths=existing,
            artifact_bytes={sens_path: b"x"},
        )
    assert exc_forb.value.code == "DEPLOYMENT_PATH_FORBIDDEN"
    # Unsafe traversal path
    trav_bnd = bnd.model_copy(update={"public_asset_digests": {"public/../x.pdf": _CV_SHA}})
    with pytest.raises(ReleaseError) as exc_trav:
        build_deployment_plan(
            binding=trav_bnd,
            target_config=cfg,
            deployment_identifier=_DEP_ID,
            current_head_sha=_BASE_SHA,
            existing_tree_paths=existing,
            artifact_bytes={"public/../x.pdf": _CV_BYTES},
        )
    assert exc_trav.value.code == "DEPLOYMENT_ARTIFACT_INVALID"
    # Synthetic transport enforces repo/branch/force-push safety
    t = _transport()
    with pytest.raises(ReleaseError) as exc_repo:
        t.read_head_commit("other/repo", _BRANCH)
    assert exc_repo.value.code == "DEPLOYMENT_TARGET_MISMATCH"
    with pytest.raises(ReleaseError) as exc_br:
        t.read_head_commit(_REPO, "other")
    assert exc_br.value.code == "DEPLOYMENT_TARGET_MISMATCH"
    with pytest.raises(ReleaseError) as exc_fp:
        t.apply_atomic_release_commit(
            repository=_REPO,
            branch=_BRANCH,
            expected_base_sha=_BASE_SHA,
            files=_artifacts(),
            commit_message="force",
            force=True,
        )
    assert exc_fp.value.code == "FORCE_PUSH_FORBIDDEN"
    with pytest.raises(ReleaseError) as exc_cu:
        t.read_tree_paths(_REPO, "c" * 40)
    assert exc_cu.value.code == "COMMIT_UNKNOWN"
    with pytest.raises(StaleRevisionError):
        t.apply_atomic_release_commit(
            repository=_REPO,
            branch=_BRANCH,
            expected_base_sha="d" * 40,
            files=_artifacts(),
            commit_message="stale",
        )


def test_group_d_g_h_m_retries_ambiguous_reconciliation_and_prod_disabled() -> None:
    auth = _auth()
    persistence, _, _, appr, appr_env, dep_env = _approved_store("rel_c2_rty", auth)

    # Group M: Production transport and for_production=True unconditionally disabled
    prod_t = DisabledProductionDeploymentTransport()
    with pytest.raises(ReleaseError) as exc_pt:
        prod_t.read_head_commit(_REPO, _BRANCH)
    assert exc_pt.value.code == "PRODUCTION_PUBLISHING_DISABLED"
    with pytest.raises(ReleaseError) as exc_pt2:
        prod_t.read_tree_paths(_REPO, _BASE_SHA)
    assert exc_pt2.value.code == "PRODUCTION_PUBLISHING_DISABLED"
    with pytest.raises(ReleaseError) as exc_pt3:
        prod_t.apply_atomic_release_commit(
            repository=_REPO,
            branch=_BRANCH,
            expected_base_sha=_BASE_SHA,
            files=_artifacts(),
            commit_message="m",
        )
    assert exc_pt3.value.code == "PRODUCTION_PUBLISHING_DISABLED"
    with pytest.raises(ReleaseError) as exc_fp:
        execute_atomic_deployment(
            persistence=persistence,
            transport=prod_t,
            target_config=_target_config(),
            release_id="rel_c2_rty",
            approval_id=appr.approval_id,
            approval_receipt_id=appr_env.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c2_rty_e4",
            verify_event_id="rel_c2_rty_e5",
            actor="job_9",
            deploy_authorization_envelope=dep_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_fp.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    # Group D: Forged/wrong deploy receipt rejected before any external write
    t_bad = _transport()
    with pytest.raises(ReleaseError) as exc_d:
        execute_atomic_deployment(
            persistence=persistence,
            transport=t_bad,
            target_config=_target_config(),
            release_id="rel_c2_rty",
            approval_id=appr.approval_id,
            approval_receipt_id=appr_env.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c2_rty_e4",
            verify_event_id="rel_c2_rty_e5",
            actor="job_9",
            deploy_authorization_envelope=dep_env.model_copy(update={"signature": "0" * 64}),
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_d.value.code == "DEPLOYMENT_RECEIPT_INVALID"
    assert t_bad.write_calls == 0

    # Group G: Transient failure retries and succeeds
    t_retry = _transport(fail_transient_count=1)
    res_retry = execute_atomic_deployment(
        persistence=persistence,
        transport=t_retry,
        target_config=_target_config(),
        release_id="rel_c2_rty",
        approval_id=appr.approval_id,
        approval_receipt_id=appr_env.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        deployment_identifier=_DEP_ID,
        artifact_bytes=_artifacts(),
        deploy_event_id="rel_c2_rty_e4",
        verify_event_id="rel_c2_rty_e5",
        actor="job_9",
        deploy_authorization_envelope=dep_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        for_production=False,
    )
    assert res_retry.attempts_used == 2
    assert res_retry.status == "applied"

    # Group H: Ambiguous timeout after external commit reconciles without duplicate write
    p2, _, _, appr2, appr_env2, dep_env2 = _approved_store("rel_c2_amb", auth)
    t_amb = _transport(ambiguous_after_write=True)
    res_amb = execute_atomic_deployment(
        persistence=p2,
        transport=t_amb,
        target_config=_target_config(),
        release_id="rel_c2_amb",
        approval_id=appr2.approval_id,
        approval_receipt_id=appr_env2.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        deployment_identifier=_DEP_ID,
        artifact_bytes=_artifacts(),
        deploy_event_id="rel_c2_amb_e4",
        verify_event_id="rel_c2_amb_e5",
        actor="job_9",
        deploy_authorization_envelope=dep_env2,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        for_production=False,
    )
    assert res_amb.status == "reconciled"
    assert res_amb.attempts_used == 1
    assert t_amb.write_calls == 1
    assert res_amb.persisted_state == ReleaseState.VERIFYING


def test_group_g_h_j_exhausted_retry_ambiguous_missing_and_post_write_failure() -> None:
    auth = _auth()
    # Exhausted transient retries
    p1, _, _, appr1, ae1, de1 = _approved_store("rel_c2_exh", auth)
    with pytest.raises(ReleaseError) as exc_exh:
        execute_atomic_deployment(
            persistence=p1,
            transport=_transport(fail_transient_count=5),
            target_config=_target_config(),
            release_id="rel_c2_exh",
            approval_id=appr1.approval_id,
            approval_receipt_id=ae1.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c2_exh_e4",
            verify_event_id="rel_c2_exh_e5",
            actor="job_9",
            deploy_authorization_envelope=de1,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_exh.value.code == "DEPLOYMENT_TRANSPORT_FAILED"

    # Ambiguous timeout where commit did NOT land
    class _AmbiguousNoLandTransport(SyntheticGitDeploymentTransport):
        def apply_atomic_release_commit(
            self,
            *,
            repository: str,
            branch: str,
            expected_base_sha: str,
            files: dict[str, bytes],
            commit_message: str,
            force: bool = False,
        ) -> str:
            raise AmbiguousTransportError("lost", code="TRANSPORT_AMBIGUOUS_TIMEOUT")

    p2, _, _, appr2, ae2, de2 = _approved_store("rel_c2_noland", auth)
    with pytest.raises(ReleaseError) as exc_amb:
        execute_atomic_deployment(
            persistence=p2,
            transport=_AmbiguousNoLandTransport(
                repository=_REPO,
                branch=_BRANCH,
                initial_commit_sha=_BASE_SHA,
                initial_files={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
            ),
            target_config=_target_config(),
            release_id="rel_c2_noland",
            approval_id=appr2.approval_id,
            approval_receipt_id=ae2.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c2_noland_e4",
            verify_event_id="rel_c2_noland_e5",
            actor="job_9",
            deploy_authorization_envelope=de2,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_amb.value.code == "DEPLOYMENT_AMBIGUOUS"

    # Group J: Persistence failure on VERIFYING after external commit landed
    class _FailSecondCommitStorage:
        def __init__(self, initial: ReleaseStoreSnapshot) -> None:
            self._inner = InMemoryReleaseStorage(initial)
            self._commits = 0

        def load_snapshot(self) -> ReleaseStoreSnapshot:
            return self._inner.load_snapshot()

        def commit_snapshot(
            self,
            snapshot: ReleaseStoreSnapshot,
            *,
            expected_revision: int,
        ) -> ReleaseStoreSnapshot:
            self._commits += 1
            if self._commits == 2:
                raise StorageError("disk full after external commit")
            return self._inner.commit_snapshot(snapshot, expected_revision=expected_revision)

    p3_base, _, _, appr3, ae3, de3 = _approved_store("rel_c2_pf", auth)
    fail_store = _FailSecondCommitStorage(p3_base.load_snapshot())
    p3 = AuthenticatedReleasePersistence(
        fail_store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    with pytest.raises(ReleaseError) as exc_pf:
        execute_atomic_deployment(
            persistence=p3,
            transport=_transport(),
            target_config=_target_config(),
            release_id="rel_c2_pf",
            approval_id=appr3.approval_id,
            approval_receipt_id=ae3.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c2_pf_e4",
            verify_event_id="rel_c2_pf_e5",
            actor="job_9",
            deploy_authorization_envelope=de3,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_pf.value.code == "DEPLOYMENT_PERSISTENCE_FAILED_AFTER_WRITE"
    # DEPLOYING was durably saved with target_commit_sha before external write!
    saved = fail_store.load_snapshot().lifecycles["rel_c2_pf"]
    assert saved.state == ReleaseState.DEPLOYING
    assert saved.deployment_record.target_commit_sha is not None
    assert fail_store.load_snapshot().last_verified_release_id is None


def test_group_e_mismatch_and_lifecycle_state_guards() -> None:
    auth = _auth()
    persistence, _, _, appr, ae, de = _approved_store("rel_c2_grd", auth)
    t = _transport()

    # Unknown release_id
    with pytest.raises(ReleaseError) as exc_nf:
        execute_atomic_deployment(
            persistence=persistence,
            transport=t,
            target_config=_target_config(),
            release_id="rel_missing",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="g1",
            verify_event_id="g2",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_nf.value.code == "RELEASE_LIFECYCLE_NOT_FOUND"

    # Missing approval record
    with pytest.raises(ReleaseError) as exc_ap:
        execute_atomic_deployment(
            persistence=persistence,
            transport=t,
            target_config=_target_config(),
            release_id="rel_c2_grd",
            approval_id="appr_missing",
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="g1",
            verify_event_id="g2",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_ap.value.code == "APPROVAL_RECORD_REQUIRED"

    # Missing approval receipt
    with pytest.raises(ReleaseError) as exc_ar:
        execute_atomic_deployment(
            persistence=persistence,
            transport=t,
            target_config=_target_config(),
            release_id="rel_c2_grd",
            approval_id=appr.approval_id,
            approval_receipt_id="rcpt_missing",
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="g1",
            verify_event_id="g2",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_ar.value.code == "APPROVAL_RECEIPT_INVALID"

    # Transport returning wrong commit SHA rejected
    class _WrongShaTransport(SyntheticGitDeploymentTransport):
        def apply_atomic_release_commit(
            self,
            *,
            repository: str,
            branch: str,
            expected_base_sha: str,
            files: dict[str, bytes],
            commit_message: str,
            force: bool = False,
        ) -> str:
            return "f" * 40

    with pytest.raises(ReleaseError) as exc_ws:
        execute_atomic_deployment(
            persistence=persistence,
            transport=_WrongShaTransport(
                repository=_REPO,
                branch=_BRANCH,
                initial_commit_sha=_BASE_SHA,
                initial_files={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
            ),
            target_config=_target_config(),
            release_id="rel_c2_grd",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c2_grd_e4",
            verify_event_id="rel_c2_grd_e5",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_ws.value.code == "DEPLOYMENT_COMMIT_MISMATCH"

    # Calling again when already DEPLOYING fails with RELEASE_NOT_APPROVED
    with pytest.raises(ReleaseError) as exc_na:
        execute_atomic_deployment(
            persistence=persistence,
            transport=t,
            target_config=_target_config(),
            release_id="rel_c2_grd",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c2_grd_e4",
            verify_event_id="rel_c2_grd_e5",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_na.value.code == "RELEASE_NOT_APPROVED"
