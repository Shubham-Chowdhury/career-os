"""Adversarial tests for provider-native transport & durable reconciliation (`015-C3`)."""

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
    NativeDeploymentPreparationBinding,
    ReleaseApprovalSubmission,
    compute_approval_digest,
    compute_authorization_payload_digest,
    compute_native_preparation_binding_digest,
)
from careeros.release.deployment import (
    DeploymentTargetConfig,
    build_deployment_plan,
    execute_native_atomic_deployment,
    reconcile_deploying_release,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_manifest_digest,
)
from careeros.release.persistence import AuthenticatedReleasePersistence
from careeros.release.provider import (
    DisabledProductionNativeTransport,
    MockGitHubNativeTransport,
    PreparedNativeCommit,
    ProviderNativeAmbiguousError,
    ProviderNativeCommitReadback,
    is_valid_git_oid,
    verify_native_readback,
)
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

_T0 = datetime(2026, 12, 23, 3, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%\x80\xffbinary-c3\n%%EOF\n"
_PORTFOLIO = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO.compute_digest()
_SNAP_SHA = f"sha256:{'3' * 64}"
_BASE_SHA = "a" * 40
_OTHER_SHA = "b" * 40
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_REPO = "owner-synth/portfolio-synth"
_BRANCH = "main"
_TARGET = "portfolio_synth"
_DEP_ID = "dep_c3_001"
_QA_EXEC_ID = "exec_c3_001"
_POLICY_VER = "2.0.0"
_KEY = b"synthetic-32-byte-signing-key-c3-8888"
_ISSUER = "synth_ci_c3"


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


def _cfg() -> DeploymentTargetConfig:
    return DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH}),
        max_retries=2,
    )


def _artifacts() -> dict[str, bytes]:
    return {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES}


def _mock_transport(
    *,
    supports_exact_ref_cas: bool = True,
    fail_transient_count: int = 0,
    ambiguous_after_write: bool = False,
    malformed_response: bool = False,
    read_head_error: bool = False,
    corrupt_readback_digest: bool = False,
) -> MockGitHubNativeTransport:
    return MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={
            "index.html": b"<html>preserved</html>",
            "scripts/build.sh": b"#!/bin/sh\necho ok\n",
            _CV_PATH: b"%PDF-1.4\n%old\n%%EOF\n",
            _CONTENT_PATH: b"{}",
        },
        initial_modes={"scripts/build.sh": "100755"},
        supports_exact_ref_cas=supports_exact_ref_cas,
        fail_transient_count=fail_transient_count,
        ambiguous_after_write=ambiguous_after_write,
        malformed_response=malformed_response,
        read_head_error=read_head_error,
        corrupt_readback_digest=corrupt_readback_digest,
    )


def _approved_and_prepared(
    release_id: str,
    auth: HmacReceiptAuthority,
    transport: MockGitHubNativeTransport,
    *,
    dep_ttl_hours: int = 1,
) -> tuple[
    AuthenticatedReleasePersistence,
    ReleaseLifecycleRecord,
    ReleaseApprovalSubmission,
    AuthenticatedReceiptEnvelope,
    AuthenticatedReceiptEnvelope,
    PreparedNativeCommit,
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
        expires_at=_T0 + timedelta(hours=2),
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
    plan = build_deployment_plan(
        binding=bnd,
        target_config=_cfg(),
        deployment_identifier=_DEP_ID,
        current_head_sha=_BASE_SHA,
        existing_tree_paths=transport.read_tree_paths(_REPO, _BASE_SHA),
        artifact_bytes=_artifacts(),
    )
    prepared = transport.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=_BASE_SHA,
        files=_artifacts(),
        commit_message=plan.commit_message,
        plan_digest=plan.plan_digest,
    )
    # Preparation MUST NOT move the branch HEAD.
    assert transport.read_head_commit(_REPO, _BRANCH) == _BASE_SHA

    ev_dep = ReleaseTransitionEvent(
        event_id=f"{release_id}_e4",
        release_id=release_id,
        expected_revision=approved.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=_T0,
        actor="job_9",
        reason=f"Authorized native deployment {_DEP_ID}",
        deployment_target=_TARGET,
        deployment_identifier=_DEP_ID,
        target_commit_sha=prepared.prepared_commit_sha,
    )
    native_prep_digest = compute_native_preparation_binding_digest(
        NativeDeploymentPreparationBinding(
            repository=prepared.repository,
            branch=prepared.branch,
            qualified_ref=prepared.qualified_ref,
            base_commit_sha=prepared.base_commit_sha,
            prepared_commit_sha=prepared.prepared_commit_sha,
            prepared_tree_sha=prepared.prepared_tree_sha,
            deployment_plan_digest=plan.plan_digest,
            artifact_digests=dict(sorted(bnd.public_asset_digests.items())),
            release_id=release_id,
            deployment_identifier=_DEP_ID,
        )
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
            deployment_target=_TARGET,
            deployment_identifier=_DEP_ID,
            event_digest=compute_event_payload_digest(ev_dep),
            policy_version=_POLICY_VER,
            native_preparation_digest=native_prep_digest,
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
        expires_at=_T0 + timedelta(hours=dep_ttl_hours),
    )
    return persistence, approved, appr, appr_env, dep_env, prepared


def test_native_deploy_separates_prepare_uses_exact_cas_and_preserves_modes() -> None:
    auth = _auth()
    t = _mock_transport()
    p, _, appr, ae, de, prepared = _approved_and_prepared("rel_c3_ok", auth, t)

    result = execute_native_atomic_deployment(
        persistence=p,
        transport=t,
        target_config=_cfg(),
        release_id="rel_c3_ok",
        approval_id=appr.approval_id,
        approval_receipt_id=ae.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        deployment_identifier=_DEP_ID,
        artifact_bytes=_artifacts(),
        deploy_event_id="rel_c3_ok_e4",
        verify_event_id="rel_c3_ok_e5",
        actor="job_9",
        deploy_authorization_envelope=de,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prepared_commit=prepared,
        for_production=False,
    )
    assert result.status == "applied"
    assert result.persisted_state == ReleaseState.VERIFYING
    assert result.target_commit_sha == prepared.prepared_commit_sha
    assert is_valid_git_oid(result.target_commit_sha)
    assert t.blob_encodings[_CV_PATH] == "base64"
    assert t.read_file(result.target_commit_sha, _CV_PATH) == _CV_BYTES
    assert t.read_file(result.target_commit_sha, "index.html") == b"<html>preserved</html>"
    assert t.read_file_mode(result.target_commit_sha, "scripts/build.sh") == "100755"
    assert t.last_update_refs_payload == {
        "name": f"refs/heads/{_BRANCH}",
        "beforeOid": _BASE_SHA,
        "afterOid": prepared.prepared_commit_sha,
        "force": False,
    }
    snap = p.load_snapshot()
    assert snap.last_verified_release_id is None
    dep = snap.lifecycles["rel_c3_ok"].deployment_record
    assert dep.repository == _REPO
    assert dep.branch == _BRANCH
    assert dep.base_commit_sha == _BASE_SHA
    assert dep.prepared_tree_sha == prepared.prepared_tree_sha
    assert dep.deployment_authorization_receipt_id == de.receipt_id


def test_disabled_production_and_unsupported_cas_fail_closed() -> None:
    auth = _auth()
    t = _mock_transport()
    p, _, appr, ae, de, prepared = _approved_and_prepared("rel_c3_dis", auth, t)

    prod = DisabledProductionNativeTransport()
    assert prod.transport_kind == "production"
    assert prod.supports_exact_ref_cas is False
    for fn in (
        lambda: prod.read_head_commit(_REPO, _BRANCH),
        lambda: prod.read_tree_paths(_REPO, _BASE_SHA),
        lambda: prod.prepare_native_commit(
            repository=_REPO,
            branch=_BRANCH,
            base_commit_sha=_BASE_SHA,
            files=_artifacts(),
            commit_message="m",
            plan_digest=prepared.plan_digest,
        ),
        lambda: prod.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref=f"refs/heads/{_BRANCH}",
            before_oid=_BASE_SHA,
            after_oid=prepared.prepared_commit_sha,
        ),
        lambda: prod.read_commit_and_artifacts(
            repository=_REPO,
            branch=_BRANCH,
            commit_sha=_BASE_SHA,
            artifact_paths=frozenset({_CV_PATH}),
        ),
    ):
        with pytest.raises(ReleaseError) as exc:
            fn()
        assert exc.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    with pytest.raises(ReleaseError) as exc_fp:
        execute_native_atomic_deployment(
            persistence=p,
            transport=t,
            target_config=_cfg(),
            release_id="rel_c3_dis",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_dis_e4",
            verify_event_id="rel_c3_dis_e5",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prepared,
            for_production=True,
        )
    assert exc_fp.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    no_cas = _mock_transport(supports_exact_ref_cas=False)
    with pytest.raises(ReleaseError) as exc_cas:
        execute_native_atomic_deployment(
            persistence=p,
            transport=no_cas,
            target_config=_cfg(),
            release_id="rel_c3_dis",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_dis_e4",
            verify_event_id="rel_c3_dis_e5",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_cas.value.code == "CAS_UNSUPPORTED"


def test_prepared_validation_and_mock_transport_security_guards() -> None:
    auth = _auth()
    t = _mock_transport()
    p, _, appr, ae, de, prepared = _approved_and_prepared("rel_c3_val", auth, t)

    bad_cases = [
        (prepared.model_copy(update={"supports_exact_ref_cas": False}), "CAS_UNSUPPORTED"),
        (prepared.model_copy(update={"branch": "other"}), "DEPLOYMENT_TARGET_MISMATCH"),
        (prepared.model_copy(update={"prepared_commit_sha": "INVALID"}), "INVALID_GIT_OID"),
        (prepared.model_copy(update={"base_commit_sha": _OTHER_SHA}), "DEPLOYMENT_COMMIT_MISMATCH"),
        (
            prepared.model_copy(update={"prepared_commit_sha": _BASE_SHA}),
            "REF_UPDATE_NOOP_REJECTED",
        ),
        (
            prepared.model_copy(update={"plan_digest": f"sha256:{'9' * 64}"}),
            "DEPLOYMENT_ARTIFACT_INVALID",
        ),
    ]
    for bad_prep, expected_code in bad_cases:
        with pytest.raises(ReleaseError) as exc:
            execute_native_atomic_deployment(
                persistence=p,
                transport=t,
                target_config=_cfg(),
                release_id="rel_c3_val",
                approval_id=appr.approval_id,
                approval_receipt_id=ae.receipt_id,
                qa_receipt_execution_id=_QA_EXEC_ID,
                policy_version=_POLICY_VER,
                deployment_identifier=_DEP_ID,
                artifact_bytes=_artifacts(),
                deploy_event_id="rel_c3_val_e4",
                verify_event_id="rel_c3_val_e5",
                actor="job_9",
                deploy_authorization_envelope=de,
                receipt_authority=auth,
                expected_issuer_id=_ISSUER,
                evaluation_time=_T0,
                prepared_commit=bad_prep,
                for_production=False,
            )
        assert exc.value.code == expected_code

    # Direct transport contract rejections
    with pytest.raises(ReleaseError) as exc_f:
        t.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref=f"refs/heads/{_BRANCH}",
            before_oid=_BASE_SHA,
            after_oid=prepared.prepared_commit_sha,
            force=True,
        )
    assert exc_f.value.code == "FORCE_PUSH_FORBIDDEN"
    with pytest.raises(ReleaseError) as exc_qr:
        t.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref="refs/heads/wrong",
            before_oid=_BASE_SHA,
            after_oid=prepared.prepared_commit_sha,
        )
    assert exc_qr.value.code == "QUALIFIED_REF_MISMATCH"
    with pytest.raises(ReleaseError) as exc_unk:
        t.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref=f"refs/heads/{_BRANCH}",
            before_oid=_BASE_SHA,
            after_oid="c" * 40,
        )
    assert exc_unk.value.code == "PREPARED_COMMIT_UNKNOWN"
    with pytest.raises(StaleRevisionError):
        t.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref=f"refs/heads/{_BRANCH}",
            before_oid=_OTHER_SHA,
            after_oid=prepared.prepared_commit_sha,
        )

    # Corrupt readback fails pre-mutation verification with ZERO ref updates
    t_corrupt = _mock_transport(corrupt_readback_digest=True)
    p2, _, appr2, ae2, de2, prep2 = _approved_and_prepared("rel_c3_rb", auth, t_corrupt)
    with pytest.raises(ReleaseError) as exc_rb:
        execute_native_atomic_deployment(
            persistence=p2,
            transport=t_corrupt,
            target_config=_cfg(),
            release_id="rel_c3_rb",
            approval_id=appr2.approval_id,
            approval_receipt_id=ae2.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_rb_e4",
            verify_event_id="rel_c3_rb_e5",
            actor="job_9",
            deploy_authorization_envelope=de2,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep2,
            for_production=False,
        )
    assert exc_rb.value.code == "DEPLOYMENT_READBACK_MISMATCH"
    assert t_corrupt.update_ref_calls == 0


def test_retries_ambiguous_post_write_failure_and_full_reconciliation_matrix() -> None:
    auth = _auth()

    # Case (A)/(E): Persistence fails on VERIFYING after ref update landed -> reconcile + replay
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
                raise StorageError("simulated disk full")
            return self._inner.commit_snapshot(snapshot, expected_revision=expected_revision)

    t_ae = _mock_transport(ambiguous_after_write=True)
    p_base, _, appr, ae, de, prepared = _approved_and_prepared("rel_c3_rec", auth, t_ae)
    fail_store = _FailSecondCommitStorage(p_base.load_snapshot())
    p_ae = AuthenticatedReleasePersistence(
        fail_store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    with pytest.raises(ReleaseError) as exc_pf:
        execute_native_atomic_deployment(
            persistence=p_ae,
            transport=t_ae,
            target_config=_cfg(),
            release_id="rel_c3_rec",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_rec_e4",
            verify_event_id="rel_c3_rec_e5",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prepared,
            for_production=False,
        )
    assert exc_pf.value.code == "DEPLOYMENT_PERSISTENCE_FAILED_AFTER_WRITE"
    assert t_ae.update_ref_calls == 1

    # Case (D): Provider read failure fails closed and preserves DEPLOYING
    t_ae.set_read_head_error(True)
    with pytest.raises(ReleaseError) as exc_rd:
        reconcile_deploying_release(
            persistence=p_ae,
            transport=t_ae,
            target_config=_cfg(),
            release_id="rel_c3_rec",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_rec_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rd.value.code == "RECONCILIATION_READ_FAILED"
    assert p_ae.load_snapshot().lifecycles["rel_c3_rec"].state == ReleaseState.DEPLOYING

    # Case (G): Contradictory target/deployment_identifier rejected
    t_ae.set_read_head_error(False)
    with pytest.raises(ReleaseError) as exc_tm:
        reconcile_deploying_release(
            persistence=p_ae,
            transport=t_ae,
            target_config=_cfg(),
            release_id="rel_c3_rec",
            deployment_identifier="dep_wrong",
            verify_event_id="rel_c3_rec_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_tm.value.code == "RECONCILIATION_TARGET_MISMATCH"

    # Case (A): HEAD == prepared commit -> reconciles to VERIFYING with ZERO extra writes
    res_rec = reconcile_deploying_release(
        persistence=p_ae,
        transport=t_ae,
        target_config=_cfg(),
        release_id="rel_c3_rec",
        deployment_identifier=_DEP_ID,
        verify_event_id="rel_c3_rec_e5",
        actor="job_9",
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        approval_id=appr.approval_id,
        approval_receipt_id=ae.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        allow_synthetic=True,
        for_production=False,
    )
    assert res_rec.status == "reconciled"
    assert res_rec.attempts_used == 0
    assert t_ae.update_ref_calls == 1
    assert res_rec.persisted_state == ReleaseState.VERIFYING

    # Case (F): Repeat reconciliation returns "replayed" idempotently
    res_rep = reconcile_deploying_release(
        persistence=p_ae,
        transport=t_ae,
        target_config=_cfg(),
        release_id="rel_c3_rec",
        deployment_identifier=_DEP_ID,
        verify_event_id="rel_c3_rec_e5",
        actor="job_9",
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        approval_id=appr.approval_id,
        approval_receipt_id=ae.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        allow_synthetic=True,
        for_production=False,
    )
    assert res_rep.status == "replayed"
    assert res_rep.attempts_used == 0
    assert t_ae.update_ref_calls == 1

    # Different verify_event_id on already-reconciled VERIFYING rejected
    with pytest.raises(ReleaseError) as exc_ev:
        reconcile_deploying_release(
            persistence=p_ae,
            transport=t_ae,
            target_config=_cfg(),
            release_id="rel_c3_rec",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_rec_other",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_ev.value.code == "RECONCILIATION_EVENT_CONFLICT"


def test_reconcile_case_b_retry_from_base_and_case_c_unrelated_head() -> None:
    auth = _auth()

    # Case (B): Exhausted transient error leaves DEPLOYING with HEAD == base; reconcile succeeds
    t_b = _mock_transport(fail_transient_count=3)
    p_b, _, appr_b, ae_b, de_b, prep_b = _approved_and_prepared("rel_c3_cb", auth, t_b)
    with pytest.raises(ReleaseError) as exc_exh:
        execute_native_atomic_deployment(
            persistence=p_b,
            transport=t_b,
            target_config=_cfg(),
            release_id="rel_c3_cb",
            approval_id=appr_b.approval_id,
            approval_receipt_id=ae_b.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_cb_e4",
            verify_event_id="rel_c3_cb_e5",
            actor="job_9",
            deploy_authorization_envelope=de_b,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_b,
            for_production=False,
        )
    assert exc_exh.value.code == "DEPLOYMENT_TRANSPORT_FAILED"
    assert t_b.read_head_commit(_REPO, _BRANCH) == _BASE_SHA

    res_b = reconcile_deploying_release(
        persistence=p_b,
        transport=t_b,
        target_config=_cfg(),
        release_id="rel_c3_cb",
        deployment_identifier=_DEP_ID,
        verify_event_id="rel_c3_cb_e5",
        actor="job_9",
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        approval_id=appr_b.approval_id,
        approval_receipt_id=ae_b.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        allow_synthetic=True,
        for_production=False,
    )
    assert res_b.status == "applied"
    assert res_b.attempts_used == 1
    assert res_b.persisted_state == ReleaseState.VERIFYING

    # Case (C): HEAD advanced to unrelated external commit -> reject retry, preserve external commit
    t_c = _mock_transport(fail_transient_count=3)
    p_c, _, appr_c, ae_c, de_c, prep_c = _approved_and_prepared("rel_c3_cc", auth, t_c)
    with pytest.raises(ReleaseError):
        execute_native_atomic_deployment(
            persistence=p_c,
            transport=t_c,
            target_config=_cfg(),
            release_id="rel_c3_cc",
            approval_id=appr_c.approval_id,
            approval_receipt_id=ae_c.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_cc_e4",
            verify_event_id="rel_c3_cc_e5",
            actor="job_9",
            deploy_authorization_envelope=de_c,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_c,
            for_production=False,
        )
    t_c.advance_external_head(_OTHER_SHA, files={"README.md": b"external"})
    with pytest.raises(ReleaseError) as exc_c:
        reconcile_deploying_release(
            persistence=p_c,
            transport=t_c,
            target_config=_cfg(),
            release_id="rel_c3_cc",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_cc_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr_c.approval_id,
            approval_receipt_id=ae_c.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_c.value.code == "RECONCILIATION_CONFLICT_HEAD_ADVANCED"
    assert t_c.read_head_commit(_REPO, _BRANCH) == _OTHER_SHA


def test_ambiguous_missing_and_legacy_incomplete_record_rejected() -> None:
    auth = _auth()

    # Ambiguous timeout where commit did NOT land
    class _AmbiguousNoLand(MockGitHubNativeTransport):
        def update_ref_exact_cas(
            self,
            *,
            repository: str,
            branch: str,
            qualified_ref: str,
            before_oid: str,
            after_oid: str,
            force: bool = False,
        ) -> str:
            raise ProviderNativeAmbiguousError("lost", code="TRANSPORT_AMBIGUOUS_TIMEOUT")

    t_nl = _AmbiguousNoLand(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
    )
    p_nl, _, appr_nl, ae_nl, de_nl, prep_nl = _approved_and_prepared("rel_c3_nl", auth, t_nl)
    with pytest.raises(ReleaseError) as exc_nl:
        execute_native_atomic_deployment(
            persistence=p_nl,
            transport=t_nl,
            target_config=_cfg(),
            release_id="rel_c3_nl",
            approval_id=appr_nl.approval_id,
            approval_receipt_id=ae_nl.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_nl_e4",
            verify_event_id="rel_c3_nl_e5",
            actor="job_9",
            deploy_authorization_envelope=de_nl,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_nl,
            for_production=False,
        )
    assert exc_nl.value.code == "DEPLOYMENT_AMBIGUOUS"

    # Legacy incomplete record (missing native preparation fields) rejected
    t_leg = _mock_transport()
    p_leg, _, appr_leg, ae_leg, _, _ = _approved_and_prepared("rel_c3_leg", auth, t_leg)
    with pytest.raises(ReleaseError) as exc_leg:
        reconcile_deploying_release(
            persistence=p_leg,
            transport=t_leg,
            target_config=_cfg(),
            release_id="rel_c3_leg",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_leg_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr_leg.approval_id,
            approval_receipt_id=ae_leg.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_leg.value.code == "RECONCILIATION_INCOMPLETE_RECORD"

    # Verify readback helper flags every mismatch
    rb = t_leg.read_commit_and_artifacts(
        repository=_REPO,
        branch=_BRANCH,
        commit_sha=_BASE_SHA,
        artifact_paths=frozenset({_CV_PATH}),
    )
    ok, errs = verify_native_readback(
        rb,
        expected_repository="other/repo",
        expected_branch="other",
        expected_parent_sha=_OTHER_SHA,
        expected_commit_sha=_OTHER_SHA,
        expected_tree_sha=_OTHER_SHA,
        expected_artifact_digests={_CV_PATH: _CV_SHA},
    )
    assert not ok
    assert len(errs) == 6


def test_provider_and_reconciliation_edge_branches_for_coverage() -> None:
    # MockGitHubNativeTransport validation edges
    with pytest.raises(ValueError):
        MockGitHubNativeTransport(
            repository=_REPO,
            branch=_BRANCH,
            initial_commit_sha="bad",
            initial_files={},
        )
    t = _mock_transport()
    with pytest.raises(ReleaseError) as exc_r:
        t.read_head_commit("other/repo", _BRANCH)
    assert exc_r.value.code == "DEPLOYMENT_TARGET_MISMATCH"
    with pytest.raises(ReleaseError) as exc_b:
        t.read_head_commit(_REPO, "other")
    assert exc_b.value.code == "DEPLOYMENT_TARGET_MISMATCH"
    with pytest.raises(ValueError):
        t.advance_external_head("bad")
    with pytest.raises(ReleaseError) as exc_tu:
        t.read_tree_paths(_REPO, "c" * 40)
    assert exc_tu.value.code == "COMMIT_UNKNOWN"
    assert t.read_file("c" * 40, _CV_PATH) is None
    assert t.read_file_mode("c" * 40, _CV_PATH) is None
    with pytest.raises(ReleaseError) as exc_bo:
        t.prepare_native_commit(
            repository=_REPO,
            branch=_BRANCH,
            base_commit_sha="bad",
            files=_artifacts(),
            commit_message="m",
            plan_digest=f"sha256:{'1' * 64}",
        )
    assert exc_bo.value.code == "INVALID_GIT_OID"
    with pytest.raises(ReleaseError) as exc_bu:
        t.prepare_native_commit(
            repository=_REPO,
            branch=_BRANCH,
            base_commit_sha="d" * 40,
            files=_artifacts(),
            commit_message="m",
            plan_digest=f"sha256:{'1' * 64}",
        )
    assert exc_bu.value.code == "COMMIT_UNKNOWN"

    t_nocas = _mock_transport(supports_exact_ref_cas=False)
    with pytest.raises(ReleaseError) as exc_nc:
        t_nocas.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref=f"refs/heads/{_BRANCH}",
            before_oid=_BASE_SHA,
            after_oid=_OTHER_SHA,
        )
    assert exc_nc.value.code == "CAS_UNSUPPORTED"
    with pytest.raises(ReleaseError) as exc_io:
        t.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref=f"refs/heads/{_BRANCH}",
            before_oid="bad",
            after_oid=_OTHER_SHA,
        )
    assert exc_io.value.code == "INVALID_GIT_OID"
    with pytest.raises(ReleaseError) as exc_noop:
        t.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref=f"refs/heads/{_BRANCH}",
            before_oid=_BASE_SHA,
            after_oid=_BASE_SHA,
        )
    assert exc_noop.value.code == "REF_UPDATE_NOOP_REJECTED"

    # Malformed GraphQL response
    t_mal = _mock_transport(malformed_response=True)
    prep_mal = t_mal.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=_BASE_SHA,
        files=_artifacts(),
        commit_message="m",
        plan_digest=f"sha256:{'1' * 64}",
    )
    with pytest.raises(ReleaseError) as exc_mal:
        t_mal.update_ref_exact_cas(
            repository=_REPO,
            branch=_BRANCH,
            qualified_ref=prep_mal.qualified_ref,
            before_oid=_BASE_SHA,
            after_oid=prep_mal.prepared_commit_sha,
        )
    assert exc_mal.value.code == "PROVIDER_MALFORMED_RESPONSE"

    # read_commit_and_artifacts error & missing-entry branches
    t.set_read_head_error(True)
    with pytest.raises(ReleaseError) as exc_re:
        t.read_commit_and_artifacts(
            repository=_REPO,
            branch=_BRANCH,
            commit_sha=_BASE_SHA,
            artifact_paths=frozenset({_CV_PATH}),
        )
    assert exc_re.value.code == "PROVIDER_READ_FAILED"
    t.set_read_head_error(False)
    with pytest.raises(ReleaseError) as exc_ri:
        t.read_commit_and_artifacts(
            repository=_REPO,
            branch=_BRANCH,
            commit_sha="bad",
            artifact_paths=frozenset({_CV_PATH}),
        )
    assert exc_ri.value.code == "INVALID_GIT_OID"
    with pytest.raises(ReleaseError) as exc_ru:
        t.read_commit_and_artifacts(
            repository=_REPO,
            branch=_BRANCH,
            commit_sha="e" * 40,
            artifact_paths=frozenset({_CV_PATH}),
        )
    assert exc_ru.value.code == "COMMIT_UNKNOWN"
    rb_miss = t.read_commit_and_artifacts(
        repository=_REPO,
        branch=_BRANCH,
        commit_sha=_BASE_SHA,
        artifact_paths=frozenset({_CV_PATH, "does/not/exist.txt"}),
    )
    assert "does/not/exist.txt" not in rb_miss.file_digests

    # Deployment & reconciliation guard branches
    auth = _auth()
    t_g = _mock_transport()
    p_g, _, appr_g, ae_g, de_g, _ = _approved_and_prepared("rel_c3_grd", auth, t_g)
    with pytest.raises(ReleaseError) as exc_nf:
        execute_native_atomic_deployment(
            persistence=p_g,
            transport=t_g,
            target_config=_cfg(),
            release_id="rel_missing",
            approval_id=appr_g.approval_id,
            approval_receipt_id=ae_g.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="e1",
            verify_event_id="e2",
            actor="job_9",
            deploy_authorization_envelope=de_g,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_nf.value.code == "RELEASE_LIFECYCLE_NOT_FOUND"
    with pytest.raises(ReleaseError) as exc_ap:
        execute_native_atomic_deployment(
            persistence=p_g,
            transport=t_g,
            target_config=_cfg(),
            release_id="rel_c3_grd",
            approval_id="appr_missing",
            approval_receipt_id=ae_g.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="e1",
            verify_event_id="e2",
            actor="job_9",
            deploy_authorization_envelope=de_g,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_ap.value.code == "APPROVAL_RECORD_REQUIRED"
    with pytest.raises(ReleaseError) as exc_ar:
        execute_native_atomic_deployment(
            persistence=p_g,
            transport=t_g,
            target_config=_cfg(),
            release_id="rel_c3_grd",
            approval_id=appr_g.approval_id,
            approval_receipt_id="rcpt_missing",
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="e1",
            verify_event_id="e2",
            actor="job_9",
            deploy_authorization_envelope=de_g,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_ar.value.code == "APPROVAL_RECEIPT_INVALID"
    with pytest.raises(ReleaseError) as exc_rp:
        reconcile_deploying_release(
            persistence=p_g,
            transport=t_g,
            target_config=_cfg(),
            release_id="rel_c3_grd",
            deployment_identifier=_DEP_ID,
            verify_event_id="e2",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr_g.approval_id,
            approval_receipt_id=ae_g.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            for_production=True,
        )
    assert exc_rp.value.code == "PRODUCTION_PUBLISHING_DISABLED"
    with pytest.raises(ReleaseError) as exc_rn:
        reconcile_deploying_release(
            persistence=p_g,
            transport=t_g,
            target_config=_cfg(),
            release_id="rel_missing",
            deployment_identifier=_DEP_ID,
            verify_event_id="e2",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr_g.approval_id,
            approval_receipt_id=ae_g.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rn.value.code == "RELEASE_LIFECYCLE_NOT_FOUND"

    # Reconcile rejects contradictory policy_version (proves non-self-referential check!)
    t_nr = _mock_transport(fail_transient_count=3)
    p_nr, _, appr_nr, ae_nr, de_nr, prep_nr = _approved_and_prepared("rel_c3_nr", auth, t_nr)
    with pytest.raises(ReleaseError):
        execute_native_atomic_deployment(
            persistence=p_nr,
            transport=t_nr,
            target_config=_cfg(),
            release_id="rel_c3_nr",
            approval_id=appr_nr.approval_id,
            approval_receipt_id=ae_nr.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_nr_e4",
            verify_event_id="rel_c3_nr_e5",
            actor="job_9",
            deploy_authorization_envelope=de_nr,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_nr,
            for_production=False,
        )
    with pytest.raises(ReleaseError) as exc_pv:
        reconcile_deploying_release(
            persistence=p_nr,
            transport=t_nr,
            target_config=_cfg(),
            release_id="rel_c3_nr",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_nr_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr_nr.approval_id,
            approval_receipt_id=ae_nr.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version="9.9.9-wrong",
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_pv.value.code == "DEPLOYMENT_RECEIPT_INVALID"

    # Reconcile Case (B) rejects unsupported CAS without writing
    t_bnc = _mock_transport(supports_exact_ref_cas=False)
    with pytest.raises(ReleaseError) as exc_bnc:
        reconcile_deploying_release(
            persistence=p_nr,
            transport=t_bnc,
            target_config=_cfg(),
            release_id="rel_c3_nr",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_nr_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr_nr.approval_id,
            approval_receipt_id=ae_nr.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_bnc.value.code == "CAS_UNSUPPORTED"


def test_fix001_002_003_004_native_binding_immutability_and_replay_auth() -> None:
    from careeros.release.store import validate_snapshot_transition

    auth = _auth()
    t = _mock_transport()
    p, _, appr, ae, de, prep = _approved_and_prepared("rel_c3_imm", auth, t)

    # Execute valid native deploy to establish immutable native metadata
    res = execute_native_atomic_deployment(
        persistence=p,
        transport=t,
        target_config=_cfg(),
        release_id="rel_c3_imm",
        approval_id=appr.approval_id,
        approval_receipt_id=ae.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        deployment_identifier=_DEP_ID,
        artifact_bytes=_artifacts(),
        deploy_event_id="rel_c3_imm_e4",
        verify_event_id="rel_c3_imm_e5",
        actor="job_9",
        deploy_authorization_envelope=de,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prepared_commit=prep,
        for_production=False,
    )
    assert res.persisted_state == ReleaseState.VERIFYING

    # FIX-003: Authenticated VERIFYING replay rejects wrong policy_version / missing approval
    with pytest.raises(ReleaseError) as exc_rpv:
        reconcile_deploying_release(
            persistence=p,
            transport=t,
            target_config=_cfg(),
            release_id="rel_c3_imm",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_imm_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version="9.9.9-bad",
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rpv.value.code == "DEPLOYMENT_RECEIPT_INVALID"
    with pytest.raises(ReleaseError) as exc_rap:
        reconcile_deploying_release(
            persistence=p,
            transport=t,
            target_config=_cfg(),
            release_id="rel_c3_imm",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_imm_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id="appr_missing",
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rap.value.code == "APPROVAL_RECORD_REQUIRED"

    # FIX-001: validate_snapshot_transition rejects mutation of any established native field
    snap = p.load_snapshot()
    lc = snap.lifecycles["rel_c3_imm"]
    rb_lc = transition_release_state(
        lc,
        ReleaseTransitionEvent(
            event_id="rel_c3_imm_rb",
            release_id="rel_c3_imm",
            expected_revision=lc.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="immutability test transition",
        ),
    )
    for field_name, bad_val in (
        ("repository", "other/repo"),
        ("branch", "other"),
        ("base_commit_sha", _OTHER_SHA),
        ("prepared_tree_sha", _OTHER_SHA),
        ("deployment_plan_digest", f"sha256:{'9' * 64}"),
        ("deployment_authorization_receipt_id", "rcpt_forged"),
    ):
        mut_lc = rb_lc.model_copy(
            update={
                "deployment_record": rb_lc.deployment_record.model_copy(
                    update={field_name: bad_val}
                )
            }
        )
        mut_snap = build_release_store_snapshot(
            revision=snap.revision + 1,
            updated_at=_T0,
            pending_release_id=snap.pending_release_id,
            last_verified_release_id=snap.last_verified_release_id,
            manifests=dict(snap.manifests),
            lifecycles={**snap.lifecycles, "rel_c3_imm": mut_lc},
            approvals=dict(snap.approvals),
            receipts=dict(snap.receipts),
        )
        with pytest.raises(ReleaseError) as exc_mut:
            validate_snapshot_transition(snap, mut_snap)
        assert exc_mut.value.code == "DEPLOYMENT_METADATA_IMMUTABLE"

    # FIX-004: execute_native_atomic_deployment rejects VERIFYING (non-APPROVED) state
    with pytest.raises(ReleaseError) as exc_na:
        execute_native_atomic_deployment(
            persistence=p,
            transport=t,
            target_config=_cfg(),
            release_id="rel_c3_imm",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="e_na",
            verify_event_id="e_na2",
            actor="job_9",
            deploy_authorization_envelope=de,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep,
            for_production=False,
        )
    assert exc_na.value.code == "RELEASE_NOT_APPROVED"


def test_fix002_004_ambiguous_head_fail_wrong_commit_and_reconcile_retry_edges() -> None:
    auth = _auth()

    # Wrong commit SHA returned by provider
    class _WrongCommitTransport(MockGitHubNativeTransport):
        def update_ref_exact_cas(
            self,
            *,
            repository: str,
            branch: str,
            qualified_ref: str,
            before_oid: str,
            after_oid: str,
            force: bool = False,
        ) -> str:
            super().update_ref_exact_cas(
                repository=repository,
                branch=branch,
                qualified_ref=qualified_ref,
                before_oid=before_oid,
                after_oid=after_oid,
                force=force,
            )
            return _OTHER_SHA

    t_wc = _WrongCommitTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
    )
    p_wc, _, appr_wc, ae_wc, de_wc, prep_wc = _approved_and_prepared("rel_c3_wc", auth, t_wc)
    with pytest.raises(ReleaseError) as exc_wc:
        execute_native_atomic_deployment(
            persistence=p_wc,
            transport=t_wc,
            target_config=_cfg(),
            release_id="rel_c3_wc",
            approval_id=appr_wc.approval_id,
            approval_receipt_id=ae_wc.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_wc_e4",
            verify_event_id="rel_c3_wc_e5",
            actor="job_9",
            deploy_authorization_envelope=de_wc,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_wc,
            for_production=False,
        )
    assert exc_wc.value.code == "DEPLOYMENT_COMMIT_MISMATCH"

    # Ambiguous timeout followed by failed HEAD read
    class _AmbiguousThenReadFail(MockGitHubNativeTransport):
        def update_ref_exact_cas(
            self,
            *,
            repository: str,
            branch: str,
            qualified_ref: str,
            before_oid: str,
            after_oid: str,
            force: bool = False,
        ) -> str:
            self.set_read_head_error(True)
            raise ProviderNativeAmbiguousError("lost", code="TRANSPORT_AMBIGUOUS_TIMEOUT")

    t_af = _AmbiguousThenReadFail(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
    )
    p_af, _, appr_af, ae_af, de_af, prep_af = _approved_and_prepared("rel_c3_af", auth, t_af)
    with pytest.raises(ReleaseError) as exc_af:
        execute_native_atomic_deployment(
            persistence=p_af,
            transport=t_af,
            target_config=_cfg(),
            release_id="rel_c3_af",
            approval_id=appr_af.approval_id,
            approval_receipt_id=ae_af.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_af_e4",
            verify_event_id="rel_c3_af_e5",
            actor="job_9",
            deploy_authorization_envelope=de_af,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_af,
            for_production=False,
        )
    assert exc_af.value.code == "RECONCILIATION_READ_FAILED"

    # Reconcile Case (B): transient retry exhaustion + invalid mode rejection before ref update
    t_af.set_read_head_error(False)

    class _BadModeTransport(MockGitHubNativeTransport):
        def read_commit_and_artifacts(
            self,
            *,
            repository: str,
            branch: str,
            commit_sha: str,
            artifact_paths: frozenset[str],
        ) -> ProviderNativeCommitReadback:
            rb = super().read_commit_and_artifacts(
                repository=repository,
                branch=branch,
                commit_sha=commit_sha,
                artifact_paths=artifact_paths,
            )
            return rb.model_copy(update={"file_modes": {p: "120000" for p in rb.file_modes}})

    t_bm = _BadModeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
    )
    p_bm, _, appr_bm, ae_bm, de_bm, prep_bm = _approved_and_prepared("rel_c3_bm", auth, t_bm)
    with pytest.raises(ReleaseError) as exc_bm:
        execute_native_atomic_deployment(
            persistence=p_bm,
            transport=t_bm,
            target_config=_cfg(),
            release_id="rel_c3_bm",
            approval_id=appr_bm.approval_id,
            approval_receipt_id=ae_bm.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_bm_e4",
            verify_event_id="rel_c3_bm_e5",
            actor="job_9",
            deploy_authorization_envelope=de_bm,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_bm,
            for_production=False,
        )
    assert exc_bm.value.code == "DEPLOYMENT_READBACK_MISMATCH"
    assert t_bm.update_ref_calls == 0

    # Reconcile Case (B) with transient retry exhaustion preserves DEPLOYING
    t_exh = _mock_transport(fail_transient_count=10)
    p_exh, _, appr_exh, ae_exh, de_exh, prep_exh = _approved_and_prepared("rel_c3_exh", auth, t_exh)
    with pytest.raises(ReleaseError) as exc_e1:
        execute_native_atomic_deployment(
            persistence=p_exh,
            transport=t_exh,
            target_config=_cfg(),
            release_id="rel_c3_exh",
            approval_id=appr_exh.approval_id,
            approval_receipt_id=ae_exh.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_exh_e4",
            verify_event_id="rel_c3_exh_e5",
            actor="job_9",
            deploy_authorization_envelope=de_exh,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_exh,
            for_production=False,
        )
    assert exc_e1.value.code == "DEPLOYMENT_TRANSPORT_FAILED"
    with pytest.raises(ReleaseError) as exc_e2:
        reconcile_deploying_release(
            persistence=p_exh,
            transport=t_exh,
            target_config=_cfg(),
            release_id="rel_c3_exh",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3_exh_e5",
            actor="job_9",
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            approval_id=appr_exh.approval_id,
            approval_receipt_id=ae_exh.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_e2.value.code == "DEPLOYMENT_TRANSPORT_FAILED"
    assert p_exh.load_snapshot().lifecycles["rel_c3_exh"].state == ReleaseState.DEPLOYING

    # Ambiguous timeout during reconcile Case (B) where commit landed recovers cleanly
    t_amb_rec = _mock_transport(fail_transient_count=3, ambiguous_after_write=True)
    p_ar, _, appr_ar, ae_ar, de_ar, prep_ar = _approved_and_prepared("rel_c3_ar", auth, t_amb_rec)
    with pytest.raises(ReleaseError):
        execute_native_atomic_deployment(
            persistence=p_ar,
            transport=t_amb_rec,
            target_config=_cfg(),
            release_id="rel_c3_ar",
            approval_id=appr_ar.approval_id,
            approval_receipt_id=ae_ar.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes=_artifacts(),
            deploy_event_id="rel_c3_ar_e4",
            verify_event_id="rel_c3_ar_e5",
            actor="job_9",
            deploy_authorization_envelope=de_ar,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prep_ar,
            for_production=False,
        )
    res_ar = reconcile_deploying_release(
        persistence=p_ar,
        transport=t_amb_rec,
        target_config=_cfg(),
        release_id="rel_c3_ar",
        deployment_identifier=_DEP_ID,
        verify_event_id="rel_c3_ar_e5",
        actor="job_9",
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        approval_id=appr_ar.approval_id,
        approval_receipt_id=ae_ar.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        allow_synthetic=True,
        for_production=False,
    )
    assert res_ar.status == "applied"
    assert res_ar.persisted_state == ReleaseState.VERIFYING
