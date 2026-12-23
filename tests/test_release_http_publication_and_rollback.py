"""Independent tests for HTTP verification, publication & forward rollback (`015-C4`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Literal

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
)
from careeros.release.http_verify import (
    DisabledProductionHttpTransport,
    HttpResponse,
    HttpVerificationTarget,
    validate_safe_https_url,
    verify_deployed_artifacts_http,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    DeploymentVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    compute_manifest_digest,
)
from careeros.release.persistence import (
    AuthenticatedReleasePersistence,
    PersistenceAuthorizationContext,
)
from careeros.release.provider import (
    MockGitHubNativeTransport,
    PreparedNativeCommit,
    ProviderNativeAmbiguousError,
)
from careeros.release.publication import publish_verified_release
from careeros.release.receipts import (
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
    SigningKeyPolicy,
)
from careeros.release.rollback import (
    RollbackAuthorizationBinding,
    compute_rollback_authorization_digest,
    execute_forward_rollback,
    finalize_rollback_recovery,
)
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    RecoveryPayloadContext,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import (
    InMemoryReleaseStorage,
    build_release_store_snapshot,
)
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    SyntheticDeploymentVerifier,
    SyntheticRecoveryVerifier,
    compute_recovery_verification_digest,
)

_T0 = datetime(2026, 12, 23, 5, 0, tzinfo=UTC)
_ORIGIN = "https://portfolio.example.com"
_HOST = "portfolio.example.com"
_REPO = "owner-synth/portfolio-synth"
_BRANCH = "main"
_TARGET = "portfolio_synth"
_QA_EXEC_ID = "exec_c4_001"
_POLICY_VER = "2.0.0"
_KEY = b"synthetic-32-byte-signing-key-c4-1234"
_ISSUER = "synth_ci_c4"
_VERIFIER_ID = "http_verifier_c4"
_BASE_SHA = "a" * 40
_OTHER_SHA = "b" * 40
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_EXTRA_PATH = "public/assets/badge.svg"
_CV_BYTES = b"%PDF-1.4\n%c4-v1\n%%EOF\n"
_CV_BYTES_V2 = b"%PDF-1.4\n%c4-v2\n%%EOF\n"
_PORTFOLIO = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_EXTRA_BYTES = b"<svg></svg>"
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CV_V2_SHA = f"sha256:{hashlib.sha256(_CV_BYTES_V2).hexdigest()}"
_CNT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CNT_CANON_SHA = _PORTFOLIO.compute_digest()
_EXTRA_SHA = f"sha256:{hashlib.sha256(_EXTRA_BYTES).hexdigest()}"
_SNAP_SHA = f"sha256:{'6' * 64}"


class _PublicResolver:
    def __init__(self, addrs: tuple[str, ...] = ("93.184.216.34",)) -> None:
        self._addrs = addrs

    def resolve(self, host: str) -> tuple[str, ...]:
        return self._addrs


class _FailResolver:
    def resolve(self, host: str) -> tuple[str, ...]:
        raise OSError("dns failed")


class _MockHttpTransport:
    def __init__(
        self,
        routes: dict[str, list[HttpResponse | Exception]],
    ) -> None:
        self._routes = {k: list(v) for k, v in routes.items()}
        self.seen_headers: list[dict[str, str]] = []

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]:
        return "synthetic"

    def fetch(
        self,
        *,
        url: str,
        headers: dict[str, str],
        timeout_seconds: float,
        max_bytes: int,
    ) -> HttpResponse:
        self.seen_headers.append(dict(headers))
        queue = self._routes[url]
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(item, Exception):
            raise item
        return item


class _PriorAuth:
    def __init__(self, *, allowed: bool = True, boom: bool = False) -> None:
        self._allowed = allowed
        self._boom = boom

    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool:
        if self._boom:
            raise RuntimeError("auth backend unavailable")
        return self._allowed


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


def _qa_digest(base_sha: str, cv_sha: str) -> str:
    gates = [QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_CORE_GATE_IDS]
    gates.extend(
        QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_BROWSER_GATE_IDS
    )
    bindings = QAReportBindings(
        snapshot_digest=_SNAP_SHA,
        source_revision=base_sha,
        portfolio_content_digest=_CNT_CANON_SHA,
        public_cv_pdf_digest=cv_sha,
    )
    dig = compute_qa_report_digest(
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
        report_digest=dig,
        evaluated_at=_T0,
    ).report_digest


def _http_target(*, max_attempts: int = 2, max_bytes: int = 500_000) -> HttpVerificationTarget:
    return HttpVerificationTarget(
        portfolio_origin=_ORIGIN,
        allowed_hosts=frozenset({_HOST}),
        artifact_url_paths={_EXTRA_PATH: "/assets/badge.svg"},
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
        max_response_bytes=max_bytes,
        timeout_seconds=5.0,
        max_attempts=max_attempts,
    )


def _valid_routes(
    *,
    dep_id: str,
    commit_sha: str,
    cv_bytes: bytes = _CV_BYTES,
    cnt_bytes: bytes = _CONTENT_BYTES,
    extra_bytes: bytes = _EXTRA_BYTES,
) -> dict[str, list[HttpResponse | Exception]]:
    return {
        f"{_ORIGIN}/": [
            HttpResponse(
                status_code=200,
                body=b"<html>ok</html>",
                headers={
                    "x-careeros-deployment-id": dep_id,
                    "x-careeros-commit-sha": commit_sha,
                },
                final_url=f"{_ORIGIN}/",
            )
        ],
        f"{_ORIGIN}/data/content.json": [
            HttpResponse(status_code=200, body=cnt_bytes, final_url=f"{_ORIGIN}/data/content.json")
        ],
        f"{_ORIGIN}/cv/resume.pdf": [
            HttpResponse(status_code=200, body=cv_bytes, final_url=f"{_ORIGIN}/cv/resume.pdf")
        ],
        f"{_ORIGIN}/assets/badge.svg": [
            HttpResponse(status_code=200, body=extra_bytes, final_url=f"{_ORIGIN}/assets/badge.svg")
        ],
    }


def _binding(
    release_id: str,
    *,
    base_sha: str = _BASE_SHA,
    cv_bytes: bytes = _CV_BYTES,
    include_extra: bool = True,
) -> CandidateApprovalBinding:
    cv_sha = f"sha256:{hashlib.sha256(cv_bytes).hexdigest()}"
    assets = {_CV_PATH: cv_sha, _CONTENT_PATH: _CNT_RAW_SHA}
    if include_extra:
        assets[_EXTRA_PATH] = _EXTRA_SHA
    return CandidateApprovalBinding(
        release_id=release_id,
        input_snapshot_digest=_SNAP_SHA,
        expected_portfolio_revision=base_sha,
        approved_content_digest=_CNT_CANON_SHA,
        cv_pdf_digest=cv_sha,
        public_asset_digests=assets,
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=_qa_digest(base_sha, cv_sha),
        evidence_classification="synthetic",
    )


def _manifest_for(bnd: CandidateApprovalBinding) -> ReleaseManifestV2:
    base = ReleaseManifestV2(
        release_id=bnd.release_id,
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=bnd.public_asset_digests,
        rendering_tool_versions=bnd.rendering_tool_versions,
        validation_results={"qa_schema_integrity": "pass"},
    )
    return base.model_copy(update={"manifest_digest": compute_manifest_digest(base)})


def _deploy_and_optionally_publish(
    *,
    auth: HmacReceiptAuthority,
    transport: MockGitHubNativeTransport,
    persistence: AuthenticatedReleasePersistence | None,
    release_id: str,
    dep_id: str,
    base_sha: str,
    artifacts: dict[str, bytes],
    cv_bytes: bytes,
    publish: bool,
    include_extra: bool = True,
) -> tuple[
    AuthenticatedReleasePersistence,
    ReleaseManifestV2,
    str,
    DeploymentVerificationEvidence,
    AuthenticatedReceiptEnvelope,
]:
    bnd = _binding(release_id, base_sha=base_sha, cv_bytes=cv_bytes, include_extra=include_extra)
    man = _manifest_for(bnd)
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
            expected_portfolio_revision=base_sha,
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
        expires_at=_T0 + timedelta(hours=3),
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
    if persistence is None:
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
    else:
        snap = persistence.load_snapshot()
        persistence.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0,
                pending_release_id=release_id,
                last_verified_release_id=snap.last_verified_release_id,
                manifests={**snap.manifests, release_id: man},
                lifecycles={**snap.lifecycles, release_id: approved},
                approvals={**snap.approvals, appr.approval_id: appr},
                receipts={**snap.receipts, appr_env.receipt_id: appr_env},
            ),
            expected_store_revision=snap.revision,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=PersistenceAuthorizationContext(
                approval_id=appr.approval_id,
                qa_report_digest=bnd.qa_report_digest,
                qa_receipt_execution_id=_QA_EXEC_ID,
                policy_version=_POLICY_VER,
            ),
        )

    cfg = DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH, _EXTRA_PATH}),
        max_retries=2,
    )
    plan = build_deployment_plan(
        binding=bnd,
        target_config=cfg,
        deployment_identifier=dep_id,
        current_head_sha=base_sha,
        existing_tree_paths=transport.read_tree_paths(_REPO, base_sha),
        artifact_bytes=artifacts,
    )
    prepared = transport.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=base_sha,
        files=artifacts,
        commit_message=plan.commit_message,
        plan_digest=plan.plan_digest,
    )
    ev_dep = ReleaseTransitionEvent(
        event_id=f"{release_id}_e4",
        release_id=release_id,
        expected_revision=approved.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=_T0,
        actor="job_9",
        reason=f"Authorized native deployment {dep_id}",
        deployment_target=_TARGET,
        deployment_identifier=dep_id,
        target_commit_sha=prepared.prepared_commit_sha,
    )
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
            release_id=release_id,
            deployment_identifier=dep_id,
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
            expected_portfolio_revision=base_sha,
            deployment_target=_TARGET,
            deployment_identifier=dep_id,
            event_digest=compute_event_payload_digest(ev_dep),
            policy_version=_POLICY_VER,
            native_preparation_digest=np_dig,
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
        expires_at=_T0 + timedelta(hours=2),
    )
    dep_res = execute_native_atomic_deployment(
        persistence=persistence,
        transport=transport,
        target_config=cfg,
        release_id=release_id,
        approval_id=appr.approval_id,
        approval_receipt_id=appr_env.receipt_id,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        deployment_identifier=dep_id,
        artifact_bytes=artifacts,
        deploy_event_id=f"{release_id}_e4",
        verify_event_id=f"{release_id}_e5",
        actor="job_9",
        deploy_authorization_envelope=dep_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prepared_commit=prepared,
        for_production=False,
    )
    ev = DeploymentVerificationEvidence(
        release_id=release_id,
        binding_digest=b_dig,
        expected_source_revision=base_sha,
        deployment_target=_TARGET,
        target_commit_sha=dep_res.target_commit_sha,
        deployment_identifier=dep_id,
        expected_content_digest=_CNT_CANON_SHA,
        observed_content_digest=_CNT_CANON_SHA,
        expected_cv_sha256=bnd.cv_pdf_digest,
        observed_cv_sha256=bnd.cv_pdf_digest,
        observed_artifact_digests=dict(sorted(bnd.public_asset_digests.items())),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_VERIFIER_ID,
    )
    vr_env = auth.issue_receipt(
        receipt_id=f"rcpt_v_{release_id.removeprefix('rel_')}",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=release_id,
        payload_digest=compute_deployment_verification_digest(ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=2),
    )
    if publish:
        publish_verified_release(
            persistence,
            release_id=release_id,
            event_id=f"{release_id}_e6",
            actor="job_10",
            reason="Verified via synthetic HTTP",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    return persistence, man, dep_res.target_commit_sha, ev, vr_env


def test_http_verify_valid_bytes_no_credentials_and_stale_poll_recovery() -> None:
    bnd = _binding("rel_c4_http")
    routes = _valid_routes(dep_id="dep_h1", commit_sha=_BASE_SHA)
    # First attempt serves stale CV bytes; second serves valid CV bytes.
    routes[f"{_ORIGIN}/cv/resume.pdf"] = [
        HttpResponse(status_code=200, body=_CV_BYTES_V2, final_url=f"{_ORIGIN}/cv/resume.pdf"),
        HttpResponse(status_code=200, body=_CV_BYTES, final_url=f"{_ORIGIN}/cv/resume.pdf"),
    ]
    tr = _MockHttpTransport(routes)
    outcome = verify_deployed_artifacts_http(
        transport=tr,
        target=_http_target(max_attempts=2),
        expected_binding=bnd,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_h1",
        expected_commit_sha=_BASE_SHA,
        verifier_id=_VERIFIER_ID,
        evaluation_time=_T0,
        resolver=_PublicResolver(),
        for_production=False,
    )
    assert outcome.verified is True
    assert outcome.attempts_used == 2
    assert outcome.evidence is not None
    assert outcome.evidence.evidence_classification == "synthetic"
    assert outcome.observed_cv_sha256 == _CV_SHA
    for hdrs in tr.seen_headers:
        assert hdrs.get("Cache-Control") == "no-cache"
        assert "authorization" not in {k.lower() for k in hdrs}


def test_http_verify_rejects_bad_identity_pdf_content_ssrf_redirects_and_limits() -> None:
    bnd = _binding("rel_c4_bad")
    # Disabled production transport & for_production=True
    prod_t = DisabledProductionHttpTransport()
    assert prod_t.transport_kind == "production"
    with pytest.raises(ReleaseError) as exc_p1:
        prod_t.fetch(url=f"{_ORIGIN}/", headers={}, timeout_seconds=1.0, max_bytes=10)
    assert exc_p1.value.code == "PRODUCTION_PUBLISHING_DISABLED"
    with pytest.raises(ReleaseError) as exc_p2:
        verify_deployed_artifacts_http(
            transport=prod_t,
            target=_http_target(),
            expected_binding=bnd,
            expected_deployment_target=_TARGET,
            expected_deployment_identifier="dep_h1",
            expected_commit_sha=_BASE_SHA,
            verifier_id=_VERIFIER_ID,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_p2.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    # URL & SSRF guards
    for bad_url, origin, resv, expected in (
        ("https://a.com/", "http://a.com", None, "invalid_portfolio_origin"),
        ("http://portfolio.example.com/", _ORIGIN, None, "insecure_url_scheme"),
        ("https://u:p@portfolio.example.com/", _ORIGIN, None, "embedded_url_credentials_forbidden"),
        ("https://evil.example.com/", _ORIGIN, None, "disallowed_or_cross_origin_host"),
        (
            "https://portfolio.example.com/",
            _ORIGIN,
            _PublicResolver(("127.0.0.1",)),
            "unsafe_resolved_ip_blocked",
        ),
        (
            "https://portfolio.example.com/",
            _ORIGIN,
            _PublicResolver(("10.0.0.5",)),
            "unsafe_resolved_ip_blocked",
        ),
        ("https://portfolio.example.com/", _ORIGIN, _FailResolver(), "dns_resolution_failed"),
    ):
        ok, err = validate_safe_https_url(
            bad_url, portfolio_origin=origin, allowed_hosts=frozenset({_HOST}), resolver=resv
        )
        assert not ok and err == expected

    # Wrong release identity header, non-PDF bytes, invalid JSON, timeout, oversized, redirect
    bad_routes = _valid_routes(dep_id="dep_wrong", commit_sha=_OTHER_SHA)
    bad_routes[f"{_ORIGIN}/cv/resume.pdf"] = [
        HttpResponse(
            status_code=200, body=b"<html>404</html>", final_url=f"{_ORIGIN}/cv/resume.pdf"
        )
    ]
    bad_routes[f"{_ORIGIN}/data/content.json"] = [
        HttpResponse(status_code=200, body=b"{not-json", final_url=f"{_ORIGIN}/data/content.json")
    ]
    bad_routes[f"{_ORIGIN}/assets/badge.svg"] = [
        HttpResponse(
            status_code=302,
            body=b"",
            final_url=f"{_ORIGIN}/assets/badge.svg",
            redirect_location="https://evil.example.com/x",
        )
    ]
    out_bad = verify_deployed_artifacts_http(
        transport=_MockHttpTransport(bad_routes),
        target=_http_target(max_attempts=1),
        expected_binding=bnd,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_h1",
        expected_commit_sha=_BASE_SHA,
        verifier_id=_VERIFIER_ID,
        evaluation_time=_T0,
        resolver=_PublicResolver(),
        for_production=False,
    )
    assert out_bad.verified is False
    assert "release_identity_mismatch" in out_bad.errors
    assert "commit_identity_mismatch" in out_bad.errors
    assert "cv_not_valid_pdf" in out_bad.errors
    assert "content_schema_invalid" in out_bad.errors
    assert any("unsafe_redirect" in e for e in out_bad.errors)

    # Timeout and oversized response
    lim_routes = _valid_routes(dep_id="dep_h1", commit_sha=_BASE_SHA)
    lim_routes[f"{_ORIGIN}/"] = [TimeoutError("slow")]
    lim_routes[f"{_ORIGIN}/cv/resume.pdf"] = [
        HttpResponse(
            status_code=200, body=b"%PDF-" + b"x" * 200, final_url=f"{_ORIGIN}/cv/resume.pdf"
        )
    ]
    out_lim = verify_deployed_artifacts_http(
        transport=_MockHttpTransport(lim_routes),
        target=_http_target(max_attempts=1, max_bytes=100),
        expected_binding=bnd,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_h1",
        expected_commit_sha=_BASE_SHA,
        verifier_id=_VERIFIER_ID,
        evaluation_time=_T0,
        resolver=_PublicResolver(),
        for_production=False,
    )
    assert out_lim.verified is False
    assert "site_fetch_failed:http_timeout" in out_lim.errors
    assert "cv_fetch_failed:response_oversized" in out_lim.errors


def test_publication_finalization_and_authenticated_idempotent_replay() -> None:
    auth = _auth()
    t = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    p, man, _, ev, vr_env = _deploy_and_optionally_publish(
        auth=auth,
        transport=t,
        persistence=None,
        release_id="rel_c4_pub",
        dep_id="dep_p1",
        base_sha=_BASE_SHA,
        artifacts={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES},
        cv_bytes=_CV_BYTES,
        publish=False,
    )
    # Production publishing disabled
    with pytest.raises(ReleaseError) as exc_prod:
        publish_verified_release(
            p,
            release_id="rel_c4_pub",
            event_id="rel_c4_pub_e6",
            actor="job_10",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=True,
        )
    assert exc_prod.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    # Synthetic evidence rejected when allow_synthetic=False
    with pytest.raises(ReleaseError) as exc_syn:
        publish_verified_release(
            p,
            release_id="rel_c4_pub",
            event_id="rel_c4_pub_e6",
            actor="job_10",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=False,
            for_production=False,
        )
    assert exc_syn.value.code == "DEPLOYMENT_VERIFICATION_INVALID"
    assert p.load_snapshot().last_verified_release_id is None

    # Valid publication advances last_verified_release_id
    pub, snap, replayed = publish_verified_release(
        p,
        release_id="rel_c4_pub",
        event_id="rel_c4_pub_e6",
        actor="job_10",
        reason="pub",
        manifest=man,
        deployment_verification_evidence=ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
        verification_receipt_envelope=vr_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    assert pub.state == ReleaseState.PUBLISHED
    assert replayed is False
    assert snap.last_verified_release_id == "rel_c4_pub"

    # Authenticated replay succeeds
    _, _, replayed2 = publish_verified_release(
        p,
        release_id="rel_c4_pub",
        event_id="rel_c4_pub_e6",
        actor="job_10",
        reason="pub",
        manifest=man,
        deployment_verification_evidence=ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
        verification_receipt_envelope=vr_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    assert replayed2 is True

    # Forged replay receipt rejected
    with pytest.raises(ReleaseError) as exc_fr:
        publish_verified_release(
            p,
            release_id="rel_c4_pub",
            event_id="rel_c4_pub_e6",
            actor="job_10",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env.model_copy(update={"signature": "0" * 64}),
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_fr.value.code == "VERIFICATION_RECEIPT_INVALID"


def test_forward_rollback_and_recovery_finalization() -> None:
    auth = _auth()
    t = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={
            "index.html": b"<html>preserved</html>",
            "scripts/build.sh": b"#!/bin/sh\necho ok\n",
        },
        initial_modes={"scripts/build.sh": "100755"},
    )
    v1_artifacts = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES}
    p, v1_man, v1_commit, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t,
        persistence=None,
        release_id="rel_c4_v1",
        dep_id="dep_v1",
        base_sha=_BASE_SHA,
        artifacts=v1_artifacts,
        cv_bytes=_CV_BYTES,
        publish=True,
    )
    v2_artifacts = {_CV_PATH: _CV_BYTES_V2, _CONTENT_PATH: _CONTENT_BYTES}
    p, _, v2_commit, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t,
        persistence=p,
        release_id="rel_c4_v2",
        dep_id="dep_v2",
        base_sha=v1_commit,
        artifacts=v2_artifacts,
        cv_bytes=_CV_BYTES_V2,
        publish=False,
        include_extra=False,
    )

    # Prepare forward rollback commit restoring v1 artifacts on top of v2_commit
    prepared_rb = t.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=v2_commit,
        files=v1_artifacts,
        commit_message="rollback(rel_c4_v2): restore rel_c4_v1",
        plan_digest=f"sha256:{'7' * 64}",
    )
    snap = p.load_snapshot()
    v1_lc = snap.lifecycles["rel_c4_v1"]
    v2_lc = snap.lifecycles["rel_c4_v2"]
    assert v1_man.manifest_digest is not None
    rb_binding = RollbackAuthorizationBinding(
        failing_release_id="rel_c4_v2",
        prior_release_id="rel_c4_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_man.manifest_digest,
        original_prior_commit_sha=v1_commit,
        incident_reference="INC-C4-001",
        repository=_REPO,
        branch=_BRANCH,
        qualified_ref=f"refs/heads/{_BRANCH}",
        expected_base_head_sha=v2_commit,
        prepared_rollback_commit_sha=prepared_rb.prepared_commit_sha,
        prepared_rollback_tree_sha=prepared_rb.prepared_tree_sha,
        restored_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        deleted_managed_paths=(),
        failing_lifecycle_revision=v2_lc.revision,
        store_revision=snap.revision,
    )
    rb_env = auth.issue_receipt(
        receipt_id="rcpt_rb_c4_001",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_c4_v2",
        payload_digest=compute_rollback_authorization_digest(rb_binding),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )

    # Revoked prior content rejected before any write
    with pytest.raises(ReleaseError) as exc_rev:
        execute_forward_rollback(
            persistence=p,
            transport=t,
            target_config=DeploymentTargetConfig(
                repository=_REPO,
                branch=_BRANCH,
                deployment_target=_TARGET,
                allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH, _EXTRA_PATH}),
            ),
            failing_release_id="rel_c4_v2",
            incident_reference="INC-C4-001",
            rollback_event_id="rel_c4_v2_rb1",
            actor="job_11",
            prior_artifact_bytes=v1_artifacts,
            prior_content_auth=_PriorAuth(allowed=False),
            prepared_rollback=prepared_rb,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rev.value.code == "PRIOR_CONTENT_REVOKED"
    assert t.read_head_commit(_REPO, _BRANCH) == v2_commit

    # Valid forward rollback applies distinct commit SHA and preserves unrelated files & modes
    rb_res = execute_forward_rollback(
        persistence=p,
        transport=t,
        target_config=DeploymentTargetConfig(
            repository=_REPO,
            branch=_BRANCH,
            deployment_target=_TARGET,
            allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH, _EXTRA_PATH}),
        ),
        failing_release_id="rel_c4_v2",
        incident_reference="INC-C4-001",
        rollback_event_id="rel_c4_v2_rb1",
        actor="job_11",
        prior_artifact_bytes=v1_artifacts,
        prior_content_auth=_PriorAuth(allowed=True),
        prepared_rollback=prepared_rb,
        rollback_authorization_envelope=rb_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    assert rb_res.status == "applied"
    assert rb_res.persisted_state == ReleaseState.ROLLING_BACK
    assert rb_res.original_prior_commit_sha == v1_commit
    assert rb_res.rollback_commit_sha != v1_commit
    assert t.read_file(rb_res.rollback_commit_sha, "index.html") == b"<html>preserved</html>"
    assert t.read_file_mode(rb_res.rollback_commit_sha, "scripts/build.sh") == "100755"
    assert t.read_file(rb_res.rollback_commit_sha, _CV_PATH) == _CV_BYTES

    # Failed HTTP recovery transitions to RECOVERY_REQUIRED (never RESTORED)
    rr_lc, rr_snap = finalize_rollback_recovery(
        persistence=p,
        failing_release_id="rel_c4_v2",
        event_id="rel_c4_v2_rec_fail",
        operator="job_11",
        incident_reference="INC-C4-001",
        reason="Restored HTTP check failed",
        recovery_verification_evidence=None,
        recovery_verifier=None,
        recovery_receipt_envelope=None,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prior_content_auth=_PriorAuth(allowed=True),
        rollback_commit_sha=rb_res.rollback_commit_sha,
        rollback_tree_sha=rb_res.rollback_tree_sha,
        allow_synthetic=True,
        for_production=False,
    )
    assert rr_lc.state == ReleaseState.RECOVERY_REQUIRED
    assert rr_snap.recovery_required is True
    assert rr_snap.last_verified_release_id == "rel_c4_v1"

    # Genuine authenticated recovery binds ACTUAL forward rollback commit & tree
    rec_ev = RecoveryVerificationEvidence(
        failing_release_id="rel_c4_v2",
        prior_release_id="rel_c4_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_man.manifest_digest,
        incident_reference="INC-C4-001",
        deployment_target=_TARGET,
        target_commit_sha=v1_commit,
        deployment_identifier="dep_v1",
        observed_content_digest=_CNT_CANON_SHA,
        observed_cv_sha256=_CV_SHA,
        observed_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_VERIFIER_ID,
        forward_rollback_commit_sha=rb_res.rollback_commit_sha,
        forward_rollback_tree_sha=rb_res.rollback_tree_sha,
    )
    # Contradictory supplied rollback identity fails closed before mutation
    with pytest.raises(ReleaseError) as exc_mm:
        finalize_rollback_recovery(
            persistence=p,
            failing_release_id="rel_c4_v2",
            event_id="rel_c4_v2_restored_bad",
            operator="job_11",
            incident_reference="INC-C4-001",
            reason="Wrong SHA",
            recovery_verification_evidence=rec_ev,
            recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_VERIFIER_ID),
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_PriorAuth(allowed=True),
            rollback_commit_sha=v1_commit,
            rollback_tree_sha=rb_res.rollback_tree_sha,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_mm.value.code == "ROLLBACK_INTENT_MISMATCH"

    # Historical-only evidence (missing forward_rollback_commit_sha) cannot authorize RESTORED
    hist_only_ev = rec_ev.model_copy(
        update={"forward_rollback_commit_sha": None, "forward_rollback_tree_sha": None}
    )
    rr_lc2, _ = finalize_rollback_recovery(
        persistence=p,
        failing_release_id="rel_c4_v2",
        event_id="rel_c4_v2_hist_only",
        operator="job_11",
        incident_reference="INC-C4-001",
        reason="Historical only evidence rejected",
        recovery_verification_evidence=hist_only_ev,
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_VERIFIER_ID),
        recovery_receipt_envelope=None,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prior_content_auth=_PriorAuth(allowed=True),
        rollback_commit_sha=rb_res.rollback_commit_sha,
        rollback_tree_sha=rb_res.rollback_tree_sha,
        allow_synthetic=True,
        for_production=False,
    )
    assert rr_lc2.state == ReleaseState.RECOVERY_REQUIRED

    rec_event = ReleaseTransitionEvent(
        event_id="rel_c4_v2_restored",
        release_id="rel_c4_v2",
        expected_revision=rr_lc2.revision,
        from_state=ReleaseState.RECOVERY_REQUIRED,
        to_state=ReleaseState.RESTORED,
        occurred_at=_T0,
        actor="job_11",
        reason="Restored content verified via HTTP",
    )
    rec_payload = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id="rel_c4_v2",
            prior_release_id="rel_c4_v1",
            prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
            prior_manifest_digest=v1_man.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=compute_event_payload_digest(rec_event),
            expected_lifecycle_revision=rr_lc2.revision,
            incident_reference="INC-C4-001",
            deployment_target=_TARGET,
            deployment_identifier="dep_v1",
            target_commit_sha=v1_commit,
            forward_rollback_commit_sha=rb_res.rollback_commit_sha,
            forward_rollback_tree_sha=rb_res.rollback_tree_sha,
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id="rcpt_rec_ok_c4",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_c4_v2",
        payload_digest=rec_payload,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    restored_lc, restored_snap = finalize_rollback_recovery(
        persistence=p,
        failing_release_id="rel_c4_v2",
        event_id="rel_c4_v2_restored",
        operator="job_11",
        incident_reference="INC-C4-001",
        reason="Restored content verified via HTTP",
        recovery_verification_evidence=rec_ev,
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_VERIFIER_ID),
        recovery_receipt_envelope=rec_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prior_content_auth=_PriorAuth(allowed=True),
        rollback_commit_sha=rb_res.rollback_commit_sha,
        rollback_tree_sha=rb_res.rollback_tree_sha,
        allow_synthetic=True,
        for_production=False,
    )
    assert restored_lc.state == ReleaseState.RESTORED
    assert restored_snap.recovery_required is False
    assert restored_snap.last_verified_release_id == "rel_c4_v1"


def test_http_publication_and_rollback_edge_branches() -> None:
    # --- http_verify.py edges ---
    bnd = _binding("rel_c4_edg")
    # Invalid/non-public IP literals & port mismatch
    ok_ip, err_ip = validate_safe_https_url(
        "https://127.0.0.1/",
        portfolio_origin="https://127.0.0.1",
        allowed_hosts=frozenset({"127.0.0.1"}),
    )
    assert not ok_ip and err_ip == "unsafe_ip_address_blocked"
    ok_pt, err_pt = validate_safe_https_url(
        "https://portfolio.example.com:8443/",
        portfolio_origin=_ORIGIN,
        allowed_hosts=frozenset({_HOST}),
    )
    assert not ok_pt and err_pt == "disallowed_or_cross_origin_host"
    ok_bi, err_bi = validate_safe_https_url(
        _ORIGIN,
        portfolio_origin=_ORIGIN,
        allowed_hosts=frozenset({_HOST}),
        resolver=_PublicResolver(("not-an-ip",)),
    )
    assert not ok_bi and err_bi == "unsafe_resolved_ip_blocked"

    with pytest.raises(ReleaseError) as exc_vid:
        verify_deployed_artifacts_http(
            transport=_MockHttpTransport(_valid_routes(dep_id="d1", commit_sha=_BASE_SHA)),
            target=_http_target(),
            expected_binding=bnd,
            expected_deployment_target=_TARGET,
            expected_deployment_identifier="d1",
            expected_commit_sha=_BASE_SHA,
            verifier_id="  ",
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_vid.value.code == "VERIFIER_ID_REQUIRED"

    # Non-200 site/content/cv/artifact, unmapped artifact, unsafe final_url, OSError/ReleaseError
    edge_routes: dict[str, list[HttpResponse | Exception]] = {
        f"{_ORIGIN}/": [HttpResponse(status_code=503, body=b"", final_url=f"{_ORIGIN}/")],
        f"{_ORIGIN}/data/content.json": [
            HttpResponse(status_code=404, body=b"", final_url=f"{_ORIGIN}/data/content.json")
        ],
        f"{_ORIGIN}/cv/resume.pdf": [
            HttpResponse(status_code=404, body=b"", final_url=f"{_ORIGIN}/cv/resume.pdf")
        ],
        f"{_ORIGIN}/assets/badge.svg": [
            HttpResponse(status_code=200, body=b"", final_url="https://evil.example.com/x")
        ],
    }
    out_e = verify_deployed_artifacts_http(
        transport=_MockHttpTransport(edge_routes),
        target=_http_target(max_attempts=1),
        expected_binding=bnd,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="d1",
        expected_commit_sha=_BASE_SHA,
        verifier_id=_VERIFIER_ID,
        evaluation_time=_T0,
        resolver=_PublicResolver(),
        for_production=False,
    )
    assert "site_http_status_503" in out_e.errors
    assert "content_http_status_404" in out_e.errors
    assert "cv_http_status_404" in out_e.errors
    assert any("unsafe_final_url" in e for e in out_e.errors)

    # Unmapped artifact & content digest mismatch & OSError/ReleaseError
    unmapped_t = _http_target(max_attempts=1).model_copy(update={"artifact_url_paths": {}})
    diff_content_model = PortfolioContent(
        custom_sections={"summary": "Different content for digest mismatch test"}
    )
    assert diff_content_model.compute_digest() != _CNT_CANON_SHA
    diff_cnt = diff_content_model.canonical_json().encode("utf-8")
    r2 = _valid_routes(dep_id="d1", commit_sha=_BASE_SHA, cnt_bytes=diff_cnt)
    r2[f"{_ORIGIN}/"] = [OSError("conn reset")]
    r2[f"{_ORIGIN}/cv/resume.pdf"] = [ReleaseError("blocked", code="HTTP_BLOCKED")]
    out_e2 = verify_deployed_artifacts_http(
        transport=_MockHttpTransport(r2),
        target=unmapped_t,
        expected_binding=bnd,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="d1",
        expected_commit_sha=_BASE_SHA,
        verifier_id=_VERIFIER_ID,
        evaluation_time=_T0,
        resolver=_PublicResolver(),
        for_production=False,
    )
    assert "site_fetch_failed:http_transport_error" in out_e2.errors
    assert "cv_fetch_failed:http_blocked" in out_e2.errors
    assert "content_digest_mismatch" in out_e2.errors
    assert f"artifact_url_unmapped:{_EXTRA_PATH}" in out_e2.errors

    # Unsafe request URL rejected before fetch & artifact 404
    r3 = _valid_routes(dep_id="d1", commit_sha=_BASE_SHA)
    r3[f"{_ORIGIN}/assets/badge.svg"] = [
        HttpResponse(status_code=404, body=b"", final_url=f"{_ORIGIN}/assets/badge.svg")
    ]
    out_e3 = verify_deployed_artifacts_http(
        transport=_MockHttpTransport(r3),
        target=_http_target(max_attempts=1),
        expected_binding=bnd,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="d1",
        expected_commit_sha=_BASE_SHA,
        verifier_id=_VERIFIER_ID,
        evaluation_time=_T0,
        resolver=_PublicResolver(("127.0.0.1",)),
        for_production=False,
    )
    assert any("unsafe_resolved_ip_blocked" in e for e in out_e3.errors)

    out_e4 = verify_deployed_artifacts_http(
        transport=_MockHttpTransport(r3),
        target=_http_target(max_attempts=1).model_copy(
            update={"require_release_identity_header": False}
        ),
        expected_binding=bnd,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="d1",
        expected_commit_sha=_BASE_SHA,
        verifier_id=_VERIFIER_ID,
        evaluation_time=_T0,
        resolver=_PublicResolver(),
        for_production=False,
    )
    assert f"artifact_http_status_404:{_EXTRA_PATH}" in out_e4.errors

    # --- publication.py edges ---
    auth = _auth()
    t = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    p, man, _, ev, vr_env = _deploy_and_optionally_publish(
        auth=auth,
        transport=t,
        persistence=None,
        release_id="rel_c4_pe",
        dep_id="dep_pe",
        base_sha=_BASE_SHA,
        artifacts={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES},
        cv_bytes=_CV_BYTES,
        publish=False,
    )
    with pytest.raises(ReleaseError) as exc_nf:
        publish_verified_release(
            p,
            release_id="rel_missing",
            event_id="e1",
            actor="j",
            reason="r",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_nf.value.code == "RELEASE_LIFECYCLE_NOT_FOUND"
    with pytest.raises(ReleaseError) as exc_mi:
        publish_verified_release(
            p,
            release_id="rel_c4_pe",
            event_id="e1",
            actor="j",
            reason="r",
            manifest=man.model_copy(update={"manifest_digest": f"sha256:{'9' * 64}"}),
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_mi.value.code == "RELEASE_STORE_MANIFEST_INVALID"
    other_man = man.model_copy(update={"expected_portfolio_revision": _OTHER_SHA})
    other_man = other_man.model_copy(update={"manifest_digest": compute_manifest_digest(other_man)})
    with pytest.raises(ReleaseError) as exc_cm:
        publish_verified_release(
            p,
            release_id="rel_c4_pe",
            event_id="e1",
            actor="j",
            reason="r",
            manifest=other_man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_cm.value.code == "RELEASE_STORE_CROSS_RECORD_MISMATCH"

    # --- rollback.py edges ---
    v1_art = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES}
    t_rb = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    p_rb, v1_m, v1_c, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_rb,
        persistence=None,
        release_id="rel_c4_ra",
        dep_id="dep_ra",
        base_sha=_BASE_SHA,
        artifacts=v1_art,
        cv_bytes=_CV_BYTES,
        publish=True,
    )
    p_rb, _, v2_c, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_rb,
        persistence=p_rb,
        release_id="rel_c4_rb",
        dep_id="dep_rb",
        base_sha=v1_c,
        artifacts={_CV_PATH: _CV_BYTES_V2, _CONTENT_PATH: _CONTENT_BYTES},
        cv_bytes=_CV_BYTES_V2,
        publish=False,
        include_extra=False,
    )
    prep = t_rb.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=v2_c,
        files=v1_art,
        commit_message="rb",
        plan_digest=f"sha256:{'8' * 64}",
    )
    snap_rb = p_rb.load_snapshot()
    v1_lc = snap_rb.lifecycles["rel_c4_ra"]
    v2_lc = snap_rb.lifecycles["rel_c4_rb"]
    assert v1_m.manifest_digest is not None
    rbb = RollbackAuthorizationBinding(
        failing_release_id="rel_c4_rb",
        prior_release_id="rel_c4_ra",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_m.manifest_digest,
        original_prior_commit_sha=v1_c,
        incident_reference="INC-E",
        repository=_REPO,
        branch=_BRANCH,
        qualified_ref=f"refs/heads/{_BRANCH}",
        expected_base_head_sha=v2_c,
        prepared_rollback_commit_sha=prep.prepared_commit_sha,
        prepared_rollback_tree_sha=prep.prepared_tree_sha,
        restored_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        deleted_managed_paths=(),
        failing_lifecycle_revision=v2_lc.revision,
        store_revision=snap_rb.revision,
    )
    rb_env = auth.issue_receipt(
        receipt_id="rcpt_rb_edg",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_c4_rb",
        payload_digest=compute_rollback_authorization_digest(rbb),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    cfg_rb = DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH, _EXTRA_PATH}),
    )
    with pytest.raises(ReleaseError) as exc_rbp:
        execute_forward_rollback(
            persistence=p_rb,
            transport=t_rb,
            target_config=cfg_rb,
            failing_release_id="rel_c4_rb",
            incident_reference="INC-E",
            rollback_event_id="e_rb",
            actor="j",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            for_production=True,
        )
    assert exc_rbp.value.code == "PRODUCTION_PUBLISHING_DISABLED"
    with pytest.raises(ReleaseError) as exc_rba:
        execute_forward_rollback(
            persistence=p_rb,
            transport=t_rb,
            target_config=cfg_rb,
            failing_release_id="rel_c4_rb",
            incident_reference="INC-E",
            rollback_event_id="e_rb",
            actor="j",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(boom=True),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rba.value.code == "PRIOR_CONTENT_AUTH_ERROR"
    with pytest.raises(ReleaseError) as exc_rbi:
        execute_forward_rollback(
            persistence=p_rb,
            transport=t_rb,
            target_config=cfg_rb,
            failing_release_id="rel_c4_rb",
            incident_reference="INC-E",
            rollback_event_id="e_rb",
            actor="j",
            prior_artifact_bytes={_CV_PATH: b"bad"},
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rbi.value.code == "PRIOR_ARTIFACT_INVENTORY_MISMATCH"
    with pytest.raises(ReleaseError) as exc_rbr:
        execute_forward_rollback(
            persistence=p_rb,
            transport=t_rb,
            target_config=cfg_rb,
            failing_release_id="rel_c4_rb",
            incident_reference="INC-E",
            rollback_event_id="e_rb",
            actor="j",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env.model_copy(update={"signature": "0" * 64}),
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rbr.value.code == "RECOVERY_RECEIPT_INVALID"
    with pytest.raises(ReleaseError) as exc_rbn:
        execute_forward_rollback(
            persistence=p_rb,
            transport=t_rb,
            target_config=cfg_rb,
            failing_release_id="rel_c4_rb",
            incident_reference="INC-E",
            rollback_event_id="e_rb",
            actor="j",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep.model_copy(update={"prepared_commit_sha": v2_c}),
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rbn.value.code == "REF_UPDATE_NOOP_REJECTED"
    with pytest.raises(ReleaseError) as exc_rbt:
        execute_forward_rollback(
            persistence=p_rb,
            transport=t_rb,
            target_config=cfg_rb,
            failing_release_id="rel_c4_rb",
            incident_reference="INC-E",
            rollback_event_id="e_rb",
            actor="j",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep.model_copy(update={"branch": "wrong"}),
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rbt.value.code == "ROLLBACK_PREPARATION_INVALID"
    with pytest.raises(ReleaseError) as exc_rbad:
        execute_forward_rollback(
            persistence=p_rb,
            transport=t_rb,
            target_config=cfg_rb,
            failing_release_id="rel_c4_rb",
            incident_reference="INC-E",
            rollback_event_id="e_rb",
            actor="j",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep.model_copy(update={"artifact_digests": {}}),
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rbad.value.code == "PRIOR_ARTIFACT_INVENTORY_MISMATCH"
    with pytest.raises(ReleaseError) as exc_rbl:
        finalize_rollback_recovery(
            persistence=p_rb,
            failing_release_id="rel_missing",
            event_id="e",
            operator="j",
            incident_reference="INC-E",
            reason="r",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_PriorAuth(),
            rollback_commit_sha=prep.prepared_commit_sha,
            rollback_tree_sha=prep.prepared_tree_sha,
            for_production=False,
        )
    assert exc_rbl.value.code == "RELEASE_LIFECYCLE_NOT_FOUND"
    with pytest.raises(ReleaseError) as exc_frp:
        finalize_rollback_recovery(
            persistence=p_rb,
            failing_release_id="rel_c4_rb",
            event_id="e",
            operator="j",
            incident_reference="INC-E",
            reason="r",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_PriorAuth(),
            rollback_commit_sha=prep.prepared_commit_sha,
            rollback_tree_sha=prep.prepared_tree_sha,
            for_production=True,
        )
    assert exc_frp.value.code == "PRODUCTION_PUBLISHING_DISABLED"


def test_publication_independent_guards_and_replay_conflict() -> None:
    auth = _auth()
    t = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    arts = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES}
    p, man, _, ev, vr_env = _deploy_and_optionally_publish(
        auth=auth,
        transport=t,
        persistence=None,
        release_id="rel_c4a_pub",
        dep_id="dep_c4a_p",
        base_sha=_BASE_SHA,
        artifacts=arts,
        cv_bytes=_CV_BYTES,
        publish=False,
    )
    # Not pending guard
    snap = p.load_snapshot()
    other_pending = build_release_store_snapshot(
        revision=snap.revision + 1,
        updated_at=_T0,
        pending_release_id=None,
        last_verified_release_id=snap.last_verified_release_id,
        manifests=dict(snap.manifests),
        lifecycles=dict(snap.lifecycles),
        approvals=dict(snap.approvals),
        receipts=dict(snap.receipts),
    )
    p.commit_authorized_snapshot(
        other_pending,
        expected_store_revision=snap.revision,
        evaluation_time=_T0,
        for_production=False,
    )
    with pytest.raises(ReleaseError) as exc_np:
        publish_verified_release(
            p,
            release_id="rel_c4a_pub",
            event_id="rel_c4a_pub_e6",
            actor="job_10",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_np.value.code == "RELEASE_NOT_PENDING"

    # Restore pending, publish cleanly, then assert replay conflict on mismatched receipt
    s2 = p.load_snapshot()
    p.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=s2.revision + 1,
            updated_at=_T0,
            pending_release_id="rel_c4a_pub",
            last_verified_release_id=s2.last_verified_release_id,
            manifests=dict(s2.manifests),
            lifecycles=dict(s2.lifecycles),
            approvals=dict(s2.approvals),
            receipts=dict(s2.receipts),
        ),
        expected_store_revision=s2.revision,
        evaluation_time=_T0,
        for_production=False,
    )
    pub, _, replayed = publish_verified_release(
        p,
        release_id="rel_c4a_pub",
        event_id="rel_c4a_pub_e6",
        actor="job_10",
        reason="pub",
        manifest=man,
        deployment_verification_evidence=ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
        verification_receipt_envelope=vr_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    assert pub.state == ReleaseState.PUBLISHED and replayed is False

    with pytest.raises(ReleaseError) as exc_rc:
        publish_verified_release(
            p,
            release_id="rel_c4a_pub",
            event_id="rel_c4a_pub_e6",
            actor="job_10",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env.model_copy(update={"receipt_id": "rcpt_other"}),
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rc.value.code == "PUBLICATION_REPLAY_CONFLICT"


def test_rollback_divergence_retry_exhaustion_and_ambiguous_recovery() -> None:
    auth = _auth()
    v1_art = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES}
    t_rb = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    p, v1_m, v1_c, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_rb,
        persistence=None,
        release_id="rel_c4a_v1",
        dep_id="dep_c4a_v1",
        base_sha=_BASE_SHA,
        artifacts=v1_art,
        cv_bytes=_CV_BYTES,
        publish=True,
    )
    p, _, v2_c, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_rb,
        persistence=p,
        release_id="rel_c4a_v2",
        dep_id="dep_c4a_v2",
        base_sha=v1_c,
        artifacts={_CV_PATH: _CV_BYTES_V2, _CONTENT_PATH: _CONTENT_BYTES},
        cv_bytes=_CV_BYTES_V2,
        publish=False,
        include_extra=False,
    )
    prep = t_rb.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=v2_c,
        files=v1_art,
        commit_message="rb",
        plan_digest=f"sha256:{'8' * 64}",
    )
    snap = p.load_snapshot()
    v1_lc = snap.lifecycles["rel_c4a_v1"]
    v2_lc = snap.lifecycles["rel_c4a_v2"]
    assert v1_m.manifest_digest is not None
    rbb = RollbackAuthorizationBinding(
        failing_release_id="rel_c4a_v2",
        prior_release_id="rel_c4a_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_m.manifest_digest,
        original_prior_commit_sha=v1_c,
        incident_reference="INC-C4A",
        repository=_REPO,
        branch=_BRANCH,
        qualified_ref=f"refs/heads/{_BRANCH}",
        expected_base_head_sha=v2_c,
        prepared_rollback_commit_sha=prep.prepared_commit_sha,
        prepared_rollback_tree_sha=prep.prepared_tree_sha,
        restored_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        deleted_managed_paths=(),
        failing_lifecycle_revision=v2_lc.revision,
        store_revision=snap.revision,
    )
    rb_env = auth.issue_receipt(
        receipt_id="rcpt_rb_c4a",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_c4a_v2",
        payload_digest=compute_rollback_authorization_digest(rbb),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    cfg = DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH, _EXTRA_PATH}),
        max_retries=1,
    )

    # Unsupported CAS rejected before persistence or write
    t_nocas = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
        supports_exact_ref_cas=False,
    )
    with pytest.raises(ReleaseError) as exc_cas:
        execute_forward_rollback(
            persistence=p,
            transport=t_nocas,
            target_config=cfg,
            failing_release_id="rel_c4a_v2",
            incident_reference="INC-C4A",
            rollback_event_id="e_rb",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_cas.value.code == "CAS_UNSUPPORTED"

    # Ambiguous timeout where forward rollback commit did NOT land raises DEPLOYMENT_AMBIGUOUS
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
        initial_files={"index.html": b"<html>site</html>"},
    )
    t_nl._commits = dict(t_rb._commits)
    t_nl._blobs = dict(t_rb._blobs)
    t_nl._head_sha = v2_c
    with pytest.raises(ReleaseError) as exc_amb:
        execute_forward_rollback(
            persistence=p,
            transport=t_nl,
            target_config=cfg,
            failing_release_id="rel_c4a_v2",
            incident_reference="INC-C4A",
            rollback_event_id="e_rb_amb",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_amb.value.code == "DEPLOYMENT_AMBIGUOUS"
    # Durable ROLLING_BACK intent was persisted BEFORE the ambiguous external write!
    saved = p.load_snapshot().lifecycles["rel_c4a_v2"]
    assert saved.state == ReleaseState.ROLLING_BACK
    assert saved.deployment_record.rollback_commit_sha == prep.prepared_commit_sha
    assert saved.deployment_record.rollback_tree_sha == prep.prepared_tree_sha
    assert saved.deployment_record.rollback_incident_reference == "INC-C4A"


def _fresh_rollback_scenario(
    prefix: str,
    *,
    max_retries: int = 1,
) -> tuple[
    HmacReceiptAuthority,
    AuthenticatedReleasePersistence,
    MockGitHubNativeTransport,
    DeploymentTargetConfig,
    PreparedNativeCommit,
    AuthenticatedReceiptEnvelope,
    dict[str, bytes],
    str,
    str,
]:
    auth = _auth()
    v1_art = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES}
    t_rb = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    v1_id = f"rel_{prefix}_v1"
    v2_id = f"rel_{prefix}_v2"
    p, v1_m, v1_c, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_rb,
        persistence=None,
        release_id=v1_id,
        dep_id=f"dep_{prefix}_v1",
        base_sha=_BASE_SHA,
        artifacts=v1_art,
        cv_bytes=_CV_BYTES,
        publish=True,
    )
    p, _, v2_c, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_rb,
        persistence=p,
        release_id=v2_id,
        dep_id=f"dep_{prefix}_v2",
        base_sha=v1_c,
        artifacts={_CV_PATH: _CV_BYTES_V2, _CONTENT_PATH: _CONTENT_BYTES},
        cv_bytes=_CV_BYTES_V2,
        publish=False,
        include_extra=False,
    )
    prep = t_rb.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=v2_c,
        files=v1_art,
        commit_message=f"rb {prefix}",
        plan_digest=f"sha256:{'8' * 64}",
    )
    snap = p.load_snapshot()
    v1_lc = snap.lifecycles[v1_id]
    v2_lc = snap.lifecycles[v2_id]
    assert v1_m.manifest_digest is not None
    rbb = RollbackAuthorizationBinding(
        failing_release_id=v2_id,
        prior_release_id=v1_id,
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_m.manifest_digest,
        original_prior_commit_sha=v1_c,
        incident_reference=f"INC-{prefix}",
        repository=_REPO,
        branch=_BRANCH,
        qualified_ref=f"refs/heads/{_BRANCH}",
        expected_base_head_sha=v2_c,
        prepared_rollback_commit_sha=prep.prepared_commit_sha,
        prepared_rollback_tree_sha=prep.prepared_tree_sha,
        restored_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        deleted_managed_paths=(),
        failing_lifecycle_revision=v2_lc.revision,
        store_revision=snap.revision,
    )
    rb_env = auth.issue_receipt(
        receipt_id=f"rcpt_rb_{prefix}",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=v2_id,
        payload_digest=compute_rollback_authorization_digest(rbb),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    cfg = DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH, _EXTRA_PATH}),
        max_retries=max_retries,
    )
    return auth, p, t_rb, cfg, prep, rb_env, v1_art, v1_c, v2_c


def test_rollback_group_a_pre_mutation_guards() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, _, v2_c = _fresh_rollback_scenario("ga")
    snap_before = p.load_snapshot()

    # Line 134: unknown failing lifecycle
    with pytest.raises(ReleaseError) as exc_nf:
        execute_forward_rollback(
            persistence=p,
            transport=t_rb,
            target_config=cfg,
            failing_release_id="rel_unknown_ga",
            incident_reference="INC-ga",
            rollback_event_id="e_ga1",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_nf.value.code == "RELEASE_LIFECYCLE_NOT_FOUND"

    # Line 139: invalid lifecycle state (PUBLISHED cannot rollback)
    with pytest.raises(ReleaseError) as exc_st:
        execute_forward_rollback(
            persistence=p,
            transport=t_rb,
            target_config=cfg,
            failing_release_id="rel_ga_v1",
            incident_reference="INC-ga",
            rollback_event_id="e_ga2",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_st.value.code == "ILLEGAL_RELEASE_TRANSITION"

    # Lines 207-208: provider HEAD read failure before rollback
    t_rb.set_read_head_error(True)
    with pytest.raises(ReleaseError) as exc_hr:
        execute_forward_rollback(
            persistence=p,
            transport=t_rb,
            target_config=cfg,
            failing_release_id="rel_ga_v2",
            incident_reference="INC-ga",
            rollback_event_id="e_ga3",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_hr.value.code == "RECONCILIATION_READ_FAILED"
    t_rb.set_read_head_error(False)

    # Line 289: pre-mutation readback digest mismatch
    t_bad_rb = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
        corrupt_readback_digest=True,
    )
    t_bad_rb._commits = dict(t_rb._commits)
    t_bad_rb._blobs = dict(t_rb._blobs)
    t_bad_rb._head_sha = v2_c
    with pytest.raises(ReleaseError) as exc_pre:
        execute_forward_rollback(
            persistence=p,
            transport=t_bad_rb,
            target_config=cfg,
            failing_release_id="rel_ga_v2",
            incident_reference="INC-ga",
            rollback_event_id="e_ga4",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_pre.value.code == "DEPLOYMENT_READBACK_MISMATCH"
    assert t_rb.read_head_commit(_REPO, _BRANCH) == v2_c
    assert p.load_snapshot() == snap_before

    # Line 146 & 452: absent last_verified_release_id
    t_np = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    p_np, _, _, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_np,
        persistence=None,
        release_id="rel_ganp_v1",
        dep_id="dep_ganp_v1",
        base_sha=_BASE_SHA,
        artifacts=v1_art,
        cv_bytes=_CV_BYTES,
        publish=False,
    )
    with pytest.raises(ReleaseError) as exc_np1:
        execute_forward_rollback(
            persistence=p_np,
            transport=t_np,
            target_config=cfg,
            failing_release_id="rel_ganp_v1",
            incident_reference="INC-ga",
            rollback_event_id="e_ganp1",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_np1.value.code == "PRIOR_RELEASE_MISSING"
    with pytest.raises(ReleaseError) as exc_np2:
        finalize_rollback_recovery(
            persistence=p_np,
            failing_release_id="rel_ganp_v1",
            event_id="e_ganp2",
            operator="job_11",
            incident_reference="INC-ga",
            reason="no prior",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_PriorAuth(),
            rollback_commit_sha=prep.prepared_commit_sha,
            rollback_tree_sha=prep.prepared_tree_sha,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_np2.value.code == "PRIOR_RELEASE_MISSING"


def test_rollback_group_b1_transient_retry_succeeds() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, _, _ = _fresh_rollback_scenario("b1", max_retries=1)
    t_rb._fail_transient_remaining = 1
    res = execute_forward_rollback(
        persistence=p,
        transport=t_rb,
        target_config=cfg,
        failing_release_id="rel_b1_v2",
        incident_reference="INC-b1",
        rollback_event_id="e_b1",
        actor="job_11",
        prior_artifact_bytes=v1_art,
        prior_content_auth=_PriorAuth(),
        prepared_rollback=prep,
        rollback_authorization_envelope=rb_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    assert res.status == "applied"
    assert res.attempts_used == 2
    assert t_rb.read_head_commit(_REPO, _BRANCH) == prep.prepared_commit_sha


def test_rollback_group_b2_transient_retry_exhausted() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, _, v2_c = _fresh_rollback_scenario(
        "b2", max_retries=1
    )
    t_rb._fail_transient_remaining = 5
    with pytest.raises(ReleaseError) as exc:
        execute_forward_rollback(
            persistence=p,
            transport=t_rb,
            target_config=cfg,
            failing_release_id="rel_b2_v2",
            incident_reference="INC-b2",
            rollback_event_id="e_b2",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc.value.code == "DEPLOYMENT_TRANSPORT_FAILED"
    assert t_rb.read_head_commit(_REPO, _BRANCH) == v2_c
    assert p.load_snapshot().lifecycles["rel_b2_v2"].state == ReleaseState.ROLLING_BACK


def test_rollback_group_b3_ambiguous_after_land_reconciles() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, _, _ = _fresh_rollback_scenario("b3")
    calls_before = t_rb.update_ref_calls
    t_rb._ambiguous_after_write = True
    res = execute_forward_rollback(
        persistence=p,
        transport=t_rb,
        target_config=cfg,
        failing_release_id="rel_b3_v2",
        incident_reference="INC-b3",
        rollback_event_id="e_b3",
        actor="job_11",
        prior_artifact_bytes=v1_art,
        prior_content_auth=_PriorAuth(),
        prepared_rollback=prep,
        rollback_authorization_envelope=rb_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    assert res.status == "reconciled"
    assert t_rb.update_ref_calls - calls_before == 1
    assert t_rb.read_head_commit(_REPO, _BRANCH) == prep.prepared_commit_sha


def test_rollback_group_b4_already_landed_skips_write() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, _, _ = _fresh_rollback_scenario("b4")
    calls_before = t_rb.update_ref_calls
    t_rb._head_sha = prep.prepared_commit_sha
    res = execute_forward_rollback(
        persistence=p,
        transport=t_rb,
        target_config=cfg,
        failing_release_id="rel_b4_v2",
        incident_reference="INC-b4",
        rollback_event_id="e_b4",
        actor="job_11",
        prior_artifact_bytes=v1_art,
        prior_content_auth=_PriorAuth(),
        prepared_rollback=prep,
        rollback_authorization_envelope=rb_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    assert res.status == "reconciled"
    assert res.attempts_used == 0
    assert t_rb.update_ref_calls - calls_before == 0


def test_rollback_group_b5_external_head_divergence() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, _, _ = _fresh_rollback_scenario("b5")
    t_rb.advance_external_head(_OTHER_SHA, files={"README.md": b"external"})
    with pytest.raises(ReleaseError) as exc:
        execute_forward_rollback(
            persistence=p,
            transport=t_rb,
            target_config=cfg,
            failing_release_id="rel_b5_v2",
            incident_reference="INC-b5",
            rollback_event_id="e_b5",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc.value.code == "RECONCILIATION_CONFLICT_HEAD_ADVANCED"
    assert t_rb.read_head_commit(_REPO, _BRANCH) == _OTHER_SHA


def test_rollback_group_b6_unexpected_return_sha() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, _, v2_c = _fresh_rollback_scenario("b6")

    class _WrongReturnTransport(MockGitHubNativeTransport):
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

    t_wr = _WrongReturnTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    t_wr._commits = dict(t_rb._commits)
    t_wr._blobs = dict(t_rb._blobs)
    t_wr._head_sha = v2_c
    with pytest.raises(ReleaseError) as exc:
        execute_forward_rollback(
            persistence=p,
            transport=t_wr,
            target_config=cfg,
            failing_release_id="rel_b6_v2",
            incident_reference="INC-b6",
            rollback_event_id="e_b6",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc.value.code == "DEPLOYMENT_COMMIT_MISMATCH"


def test_rollback_group_b7_post_mutation_head_mismatch() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, _, v2_c = _fresh_rollback_scenario("b7")

    class _PostHeadMismatchTransport(MockGitHubNativeTransport):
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
            res = super().update_ref_exact_cas(
                repository=repository,
                branch=branch,
                qualified_ref=qualified_ref,
                before_oid=before_oid,
                after_oid=after_oid,
                force=force,
            )
            self._head_sha = _OTHER_SHA
            return res

    t_pm = _PostHeadMismatchTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    t_pm._commits = dict(t_rb._commits)
    t_pm._blobs = dict(t_rb._blobs)
    t_pm._head_sha = v2_c
    with pytest.raises(ReleaseError) as exc:
        execute_forward_rollback(
            persistence=p,
            transport=t_pm,
            target_config=cfg,
            failing_release_id="rel_b7_v2",
            incident_reference="INC-b7",
            rollback_event_id="e_b7",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc.value.code == "DEPLOYMENT_COMMIT_MISMATCH"


def test_rollback_group_c_missing_intent_and_recovery_exception_fallback() -> None:
    auth, p, t_rb, cfg, prep, rb_env, v1_art, v1_c, _ = _fresh_rollback_scenario("gc")

    # Line 470: finalize_rollback_recovery without persisted rollback intent
    with pytest.raises(ReleaseError) as exc_mi:
        finalize_rollback_recovery(
            persistence=p,
            failing_release_id="rel_gc_v2",
            event_id="e_gc_mi",
            operator="job_11",
            incident_reference="INC-gc",
            reason="missing intent",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_PriorAuth(),
            rollback_commit_sha=prep.prepared_commit_sha,
            rollback_tree_sha=prep.prepared_tree_sha,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_mi.value.code == "ROLLBACK_INTENT_MISSING"

    # Lines 572-573: valid-shaped recovery evidence with bad receipt triggers exception fallback
    rb_res = execute_forward_rollback(
        persistence=p,
        transport=t_rb,
        target_config=cfg,
        failing_release_id="rel_gc_v2",
        incident_reference="INC-gc",
        rollback_event_id="e_gc_rb",
        actor="job_11",
        prior_artifact_bytes=v1_art,
        prior_content_auth=_PriorAuth(),
        prepared_rollback=prep,
        rollback_authorization_envelope=rb_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    snap = p.load_snapshot()
    v1_lc = snap.lifecycles["rel_gc_v1"]
    v1_man = snap.manifests["rel_gc_v1"]
    assert v1_man.manifest_digest is not None
    rec_ev = RecoveryVerificationEvidence(
        failing_release_id="rel_gc_v2",
        prior_release_id="rel_gc_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_man.manifest_digest,
        incident_reference="INC-gc",
        deployment_target=_TARGET,
        target_commit_sha=v1_c,
        deployment_identifier="dep_gc_v1",
        observed_content_digest=_CNT_CANON_SHA,
        observed_cv_sha256=_CV_SHA,
        observed_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_VERIFIER_ID,
        forward_rollback_commit_sha=rb_res.rollback_commit_sha,
        forward_rollback_tree_sha=rb_res.rollback_tree_sha,
    )
    bad_rec_env = auth.issue_receipt(
        receipt_id="rcpt_bad_rec_gc",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_gc_v2",
        payload_digest=f"sha256:{'0' * 64}",
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rr_lc, rr_snap = finalize_rollback_recovery(
        persistence=p,
        failing_release_id="rel_gc_v2",
        event_id="e_gc_fail",
        operator="job_11",
        incident_reference="INC-gc",
        reason="bad receipt fallback",
        recovery_verification_evidence=rec_ev,
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_VERIFIER_ID),
        recovery_receipt_envelope=bad_rec_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prior_content_auth=_PriorAuth(),
        rollback_commit_sha=rb_res.rollback_commit_sha,
        rollback_tree_sha=rb_res.rollback_tree_sha,
        allow_synthetic=True,
        for_production=False,
    )
    assert rr_lc.state == ReleaseState.RECOVERY_REQUIRED
    assert rr_snap.recovery_required is True
    assert rr_snap.last_verified_release_id == "rel_gc_v1"
