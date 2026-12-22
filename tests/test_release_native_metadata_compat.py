"""Compatibility & authorization regression tests for native vs legacy metadata (`015-C3b`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from careeros.errors import ReleaseError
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
from careeros.release.persistence import (
    AuthenticatedReleasePersistence,
    PersistenceAuthorizationContext,
)
from careeros.release.provider import (
    MockGitHubNativeTransport,
    ProviderNativeCommitReadback,
    ProviderNativeTransientError,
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

_T0 = datetime(2026, 12, 23, 4, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%c3b\n%%EOF\n"
_PORTFOLIO = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO.compute_digest()
_SNAP_SHA = f"sha256:{'4' * 64}"
_BASE_SHA = "a" * 40
_OTHER_SHA = "b" * 40
_TREE_SHA = "c" * 40
_TARGET_SHA = "d" * 40
_PLAN_DIG = f"sha256:{'5' * 64}"
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_REPO = "owner-synth/portfolio-synth"
_BRANCH = "main"
_TARGET = "portfolio_synth"
_DEP_ID = "dep_c3b_001"
_QA_EXEC_ID = "exec_c3b_001"
_POLICY_VER = "2.0.0"
_KEY = b"synthetic-32-byte-signing-key-c3b-999"
_ISSUER = "synth_ci_c3b"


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


def _approved_base(
    release_id: str,
    auth: HmacReceiptAuthority,
) -> tuple[
    AuthenticatedReleasePersistence,
    ReleaseStoreSnapshot,
    ReleaseLifecycleRecord,
    ReleaseApprovalSubmission,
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
    snap = build_release_store_snapshot(
        revision=0,
        updated_at=_T0,
        pending_release_id=release_id,
        manifests={release_id: man},
        lifecycles={release_id: approved},
        approvals={appr.approval_id: appr},
        receipts={appr_env.receipt_id: appr_env},
    )
    store = InMemoryReleaseStorage(snap)
    persistence = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    return persistence, snap, approved, appr, appr_env


def _make_deploy_attempt(
    *,
    release_id: str,
    auth: HmacReceiptAuthority,
    approved: ReleaseLifecycleRecord,
    appr: ReleaseApprovalSubmission,
    appr_env: AuthenticatedReceiptEnvelope,
    target_commit_sha: str | None = _TARGET_SHA,
    native_updates: dict[str, str | None] | None = None,
    sign_native: bool = True,
    receipt_id: str = "rcpt_d_c3b",
) -> tuple[ReleaseLifecycleRecord, AuthenticatedReceiptEnvelope, PersistenceAuthorizationContext]:
    bnd = approved.candidate_binding
    b_dig = compute_candidate_binding_digest(bnd)
    ev_dep = ReleaseTransitionEvent(
        event_id=f"{release_id}_e4",
        release_id=release_id,
        expected_revision=approved.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=_T0,
        actor="job_9",
        reason="deploy",
        deployment_target=_TARGET,
        deployment_identifier=_DEP_ID,
        target_commit_sha=target_commit_sha,
    )
    native_prep_dig = None
    if sign_native:
        native_prep_dig = compute_native_preparation_binding_digest(
            NativeDeploymentPreparationBinding(
                repository=_REPO,
                branch=_BRANCH,
                qualified_ref=f"refs/heads/{_BRANCH}",
                base_commit_sha=_BASE_SHA,
                prepared_commit_sha=_TARGET_SHA,
                prepared_tree_sha=_TREE_SHA,
                deployment_plan_digest=_PLAN_DIG,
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
            native_preparation_digest=native_prep_dig,
        )
    )
    dep_env = auth.issue_receipt(
        receipt_id=receipt_id,
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=release_id,
        payload_digest=dep_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    deploying = transition_release_state(
        approved,
        ev_dep,
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=release_id,
            binding_digest=b_dig,
            expected_payload_digest=dep_dig,
            authority_mode="simulation",
            receipt_envelope=dep_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=dep_dig,
        trusted_evaluation_time=_T0,
    )
    if native_updates is not None:
        deploying = deploying.model_copy(
            update={
                "deployment_record": deploying.deployment_record.model_copy(update=native_updates)
            }
        )
    ctx = PersistenceAuthorizationContext(
        approval_id=appr.approval_id,
        approval_receipt_id=appr_env.receipt_id,
        qa_report_digest=bnd.qa_report_digest,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        deployment_target=_TARGET,
        deployment_identifier=_DEP_ID,
    )
    return deploying, dep_env, ctx


def _full_native_map(receipt_id: str = "rcpt_d_c3b") -> dict[str, str | None]:
    return {
        "repository": _REPO,
        "branch": _BRANCH,
        "base_commit_sha": _BASE_SHA,
        "prepared_tree_sha": _TREE_SHA,
        "deployment_plan_digest": _PLAN_DIG,
        "deployment_authorization_receipt_id": receipt_id,
    }


def _commit_proposed(
    persistence: AuthenticatedReleasePersistence,
    snap: ReleaseStoreSnapshot,
    release_id: str,
    deploying: ReleaseLifecycleRecord,
    dep_env: AuthenticatedReceiptEnvelope,
    ctx: PersistenceAuthorizationContext,
) -> ReleaseStoreSnapshot:
    return persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap.revision + 1,
            updated_at=_T0,
            pending_release_id=snap.pending_release_id,
            last_verified_release_id=snap.last_verified_release_id,
            manifests=dict(snap.manifests),
            lifecycles={**snap.lifecycles, release_id: deploying},
            approvals=dict(snap.approvals),
            receipts={**snap.receipts, dep_env.receipt_id: dep_env},
        ),
        expected_store_revision=snap.revision,
        evaluation_time=_T0,
        for_production=False,
        authorization_context=ctx,
    )


def test_case_a_legacy_target_commit_sha_without_native_fields_valid() -> None:
    auth = _auth()
    p, snap, approved, appr, ae = _approved_base("rel_c3b_leg", auth)
    dep_lc, dep_env, ctx = _make_deploy_attempt(
        release_id="rel_c3b_leg",
        auth=auth,
        approved=approved,
        appr=appr,
        appr_env=ae,
        target_commit_sha=_TARGET_SHA,
        native_updates=None,
        sign_native=False,
    )
    committed = _commit_proposed(p, snap, "rel_c3b_leg", dep_lc, dep_env, ctx)
    assert committed.revision == snap.revision + 1
    assert committed.lifecycles["rel_c3b_leg"].state == ReleaseState.DEPLOYING
    assert committed.lifecycles["rel_c3b_leg"].deployment_record.repository is None


def test_case_b_complete_native_metadata_and_receipt_valid() -> None:
    auth = _auth()
    p, snap, approved, appr, ae = _approved_base("rel_c3b_nat", auth)
    dep_lc, dep_env, ctx = _make_deploy_attempt(
        release_id="rel_c3b_nat",
        auth=auth,
        approved=approved,
        appr=appr,
        appr_env=ae,
        target_commit_sha=_TARGET_SHA,
        native_updates=_full_native_map(),
        sign_native=True,
    )
    committed = _commit_proposed(p, snap, "rel_c3b_nat", dep_lc, dep_env, ctx)
    rec = committed.lifecycles["rel_c3b_nat"].deployment_record
    assert rec.repository == _REPO
    assert rec.prepared_tree_sha == _TREE_SHA
    assert rec.deployment_authorization_receipt_id == dep_env.receipt_id


def test_cases_c_d_partial_native_and_missing_target_commit_rejected() -> None:
    auth = _auth()
    p, snap, approved, appr, ae = _approved_base("rel_c3b_part", auth)
    base_native = _full_native_map()

    for drop_key in base_native:
        partial = {**base_native, drop_key: None}
        dep_lc, dep_env, ctx = _make_deploy_attempt(
            release_id="rel_c3b_part",
            auth=auth,
            approved=approved,
            appr=appr,
            appr_env=ae,
            native_updates=partial,
            sign_native=True,
        )
        with pytest.raises(ReleaseError) as exc:
            _commit_proposed(p, snap, "rel_c3b_part", dep_lc, dep_env, ctx)
        assert exc.value.code == "DEPLOYMENT_METADATA_INCOMPLETE"
        assert p.load_snapshot() == snap

    # Case (D): Native metadata present without target_commit_sha
    dep_lc_nt, dep_env_nt, ctx_nt = _make_deploy_attempt(
        release_id="rel_c3b_part",
        auth=auth,
        approved=approved,
        appr=appr,
        appr_env=ae,
        target_commit_sha=None,
        native_updates=base_native,
        sign_native=True,
    )
    with pytest.raises(ReleaseError) as exc_nt:
        _commit_proposed(p, snap, "rel_c3b_part", dep_lc_nt, dep_env_nt, ctx_nt)
    assert exc_nt.value.code == "DEPLOYMENT_METADATA_INCOMPLETE"
    assert p.load_snapshot() == snap


def test_cases_e_f_g_h_downgrade_upgrade_tampering_and_snapshot_preservation() -> None:
    auth = _auth()
    p, snap, approved, appr, ae = _approved_base("rel_c3b_tam", auth)

    # Case (E): Native receipt with ALL native metadata stripped -> MUST FAIL (no downgrade!)
    dep_e, env_e, ctx_e = _make_deploy_attempt(
        release_id="rel_c3b_tam",
        auth=auth,
        approved=approved,
        appr=appr,
        appr_env=ae,
        native_updates=None,
        sign_native=True,
    )
    with pytest.raises(ReleaseError) as exc_e:
        _commit_proposed(p, snap, "rel_c3b_tam", dep_e, env_e, ctx_e)
    assert exc_e.value.code == "DEPLOYMENT_RECEIPT_INVALID"
    assert p.load_snapshot() == snap

    # Case (F): Legacy receipt with newly added native metadata -> MUST FAIL
    dep_f, env_f, ctx_f = _make_deploy_attempt(
        release_id="rel_c3b_tam",
        auth=auth,
        approved=approved,
        appr=appr,
        appr_env=ae,
        native_updates=_full_native_map(),
        sign_native=False,
    )
    with pytest.raises(ReleaseError) as exc_f:
        _commit_proposed(p, snap, "rel_c3b_tam", dep_f, env_f, ctx_f)
    assert exc_f.value.code == "DEPLOYMENT_RECEIPT_INVALID"
    assert p.load_snapshot() == snap

    # Case (G): Modified native fields, invalid OIDs, base mismatch, receipt ID mismatch
    bad_mutations = [
        ({"repository": "evil/repo"}, "DEPLOYMENT_RECEIPT_INVALID"),
        ({"branch": "other"}, "DEPLOYMENT_RECEIPT_INVALID"),
        ({"prepared_tree_sha": _OTHER_SHA}, "DEPLOYMENT_RECEIPT_INVALID"),
        ({"deployment_plan_digest": f"sha256:{'9' * 64}"}, "DEPLOYMENT_RECEIPT_INVALID"),
        (
            {"deployment_authorization_receipt_id": "rcpt_wrong"},
            "DEPLOYMENT_METADATA_CONTRADICTION",
        ),
        ({"prepared_tree_sha": "INVALID"}, "INVALID_GIT_OID"),
        ({"base_commit_sha": _OTHER_SHA}, "DEPLOYMENT_METADATA_CONTRADICTION"),
    ]
    for patch, expected_code in bad_mutations:
        dep_g, env_g, ctx_g = _make_deploy_attempt(
            release_id="rel_c3b_tam",
            auth=auth,
            approved=approved,
            appr=appr,
            appr_env=ae,
            native_updates={**_full_native_map(), **patch},
            sign_native=True,
        )
        with pytest.raises(ReleaseError) as exc_g:
            _commit_proposed(p, snap, "rel_c3b_tam", dep_g, env_g, ctx_g)
        assert exc_g.value.code == expected_code
        assert p.load_snapshot() == snap


def test_fix003_dropped_base_tree_and_readback_error_preserve_zero_writes() -> None:
    auth = _auth()

    class _DropTreeEntryTransport(MockGitHubNativeTransport):
        def read_tree_paths(self, repository: str, commit_sha: str) -> frozenset[str]:
            paths = super().read_tree_paths(repository, commit_sha)
            if commit_sha != _BASE_SHA:
                return paths - {"index.html"}
            return paths

    t_drop = _DropTreeEntryTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={
            "index.html": b"<html>keep</html>",
            _CV_PATH: _CV_BYTES,
            _CONTENT_PATH: _CONTENT_BYTES,
        },
    )
    p, snap, approved, appr, ae = _approved_base("rel_c3b_drp", auth)
    cfg = DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH}),
        max_retries=1,
    )
    plan = build_deployment_plan(
        binding=approved.candidate_binding,
        target_config=cfg,
        deployment_identifier=_DEP_ID,
        current_head_sha=_BASE_SHA,
        existing_tree_paths=t_drop.read_tree_paths(_REPO, _BASE_SHA),
        artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
    )
    prepared = t_drop.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=_BASE_SHA,
        files={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
        commit_message=plan.commit_message,
        plan_digest=plan.plan_digest,
    )
    ev_dep = ReleaseTransitionEvent(
        event_id="rel_c3b_drp_e4",
        release_id="rel_c3b_drp",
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
    bnd = approved.candidate_binding
    np_dig = compute_native_preparation_binding_digest(
        NativeDeploymentPreparationBinding(
            repository=prepared.repository,
            branch=prepared.branch,
            qualified_ref=prepared.qualified_ref,
            base_commit_sha=prepared.base_commit_sha,
            prepared_commit_sha=prepared.prepared_commit_sha,
            prepared_tree_sha=prepared.prepared_tree_sha,
            deployment_plan_digest=plan.plan_digest,
            artifact_digests=dict(sorted(bnd.public_asset_digests.items())),
            release_id="rel_c3b_drp",
            deployment_identifier=_DEP_ID,
        )
    )
    dep_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="deployment_authorization",
            release_id="rel_c3b_drp",
            binding_digest=compute_candidate_binding_digest(bnd),
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            approval_receipt_id=ae.receipt_id,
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
            native_preparation_digest=np_dig,
        )
    )
    dep_env = auth.issue_receipt(
        receipt_id="rcpt_d_drp",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_c3b_drp",
        payload_digest=dep_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    with pytest.raises(ReleaseError) as exc_drop:
        execute_native_atomic_deployment(
            persistence=p,
            transport=t_drop,
            target_config=cfg,
            release_id="rel_c3b_drp",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
            deploy_event_id="rel_c3b_drp_e4",
            verify_event_id="rel_c3b_drp_e5",
            actor="job_9",
            deploy_authorization_envelope=dep_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prepared,
            for_production=False,
        )
    assert exc_drop.value.code == "DEPLOYMENT_READBACK_MISMATCH"
    assert t_drop.update_ref_calls == 0
    assert p.load_snapshot() == snap

    # Pre-mutation readback exception triggers RECONCILIATION_READ_FAILED with zero writes
    class _ReadbackFailTransport(MockGitHubNativeTransport):
        def read_commit_and_artifacts(
            self,
            *,
            repository: str,
            branch: str,
            commit_sha: str,
            artifact_paths: frozenset[str],
        ) -> ProviderNativeCommitReadback:
            raise ProviderNativeTransientError("readback failed", code="PROVIDER_READ_FAILED")

    t_rf = _ReadbackFailTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={
            "index.html": b"<html>keep</html>",
            _CV_PATH: _CV_BYTES,
            _CONTENT_PATH: _CONTENT_BYTES,
        },
    )
    with pytest.raises(ReleaseError) as exc_rf:
        execute_native_atomic_deployment(
            persistence=p,
            transport=t_rf,
            target_config=cfg,
            release_id="rel_c3b_drp",
            approval_id=appr.approval_id,
            approval_receipt_id=ae.receipt_id,
            qa_receipt_execution_id=_QA_EXEC_ID,
            policy_version=_POLICY_VER,
            deployment_identifier=_DEP_ID,
            artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
            deploy_event_id="rel_c3b_drp_e4",
            verify_event_id="rel_c3b_drp_e5",
            actor="job_9",
            deploy_authorization_envelope=dep_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prepared_commit=prepared,
            for_production=False,
        )
    assert exc_rf.value.code == "RECONCILIATION_READ_FAILED"
    assert t_rf.update_ref_calls == 0

    t_ok = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={
            "index.html": b"<html>keep</html>",
            _CV_PATH: _CV_BYTES,
            _CONTENT_PATH: _CONTENT_BYTES,
        },
        read_head_error=True,
    )
    with pytest.raises(ReleaseError) as exc_hr:
        reconcile_deploying_release(
            persistence=p,
            transport=t_ok,
            target_config=cfg,
            release_id="rel_c3b_drp",
            deployment_identifier=_DEP_ID,
            verify_event_id="rel_c3b_drp_e5",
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
    assert exc_hr.value.code == "RECONCILIATION_INCOMPLETE_RECORD"
