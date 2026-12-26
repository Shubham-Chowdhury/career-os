"""Regression tests A-M for authenticated candidate release & rollback (`Prompt 016-D2`).

Uses deterministic mocked browser observations and `MockGitHubNativeTransport` in Foundation CI;
actual hosted Chromium execution runs separately in `browser-qa.yml`
(`mode=candidate_release_integration`).
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from careeros.automation.browser_stage import (
    render_candidate_preview_html,
    verify_candidate_for_browser_qa,
)
from careeros.automation.candidate import (
    AuthoritativeCandidatePreparationResult,
    build_synthetic_authoritative_collector,
    build_synthetic_initial_vault_bundle,
    create_synthetic_portfolio_repo,
    prepare_authoritative_candidate,
)
from careeros.automation.release_stage import (
    NativeCommitHttpTransport,
    SyntheticApprovalIssuerVerifier,
    SyntheticPriorContentAuthorizer,
    SyntheticReleaseAuthorities,
    build_candidate_release_binding,
    derive_release_id_from_candidate_id,
    execute_authenticated_candidate_release,
    execute_authenticated_candidate_rollback,
)
from careeros.cv.models import ContactDisclosurePolicy
from careeros.errors import ReleaseError, StorageError
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import ProvenanceSource, PublicationDestination
from careeros.knowledge.privacy import record_content_digest
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    DEFAULT_PUBLIC_CV_PATH,
    PortfolioContent,
)
from careeros.qa.browser import REQUIRED_NEGATIVE_CONTROLS, VIEWPORT_MATRIX
from careeros.qa.models import TrustedExecutionReceipt
from careeros.release.approval import ReleaseApprovalSubmission
from careeros.release.deployment import DeploymentTargetConfig
from careeros.release.models import ReleaseState, sha256_bytes
from careeros.release.persistence import AuthenticatedReleasePersistence
from careeros.release.provider import MockGitHubNativeTransport
from careeros.release.store import FileReleaseStorage, build_release_store_snapshot
from careeros.release.verification import RecoveryVerificationEvidence
from careeros.vault.store import FileVaultStorage

_T0 = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
_BASE_OID = "1" * 40
_REPO = "example-synth/portfolio-v2"
_BRANCH = "main"
_PRESERVED = ("index.html", "src/App.tsx", "src/index.css")
_POLICY = ContactDisclosurePolicy(include_public_emails=["public@example.dev"])
_TARGET_CFG = DeploymentTargetConfig(
    repository=_REPO,
    branch=_BRANCH,
    deployment_target="synthetic_pages",
    allowed_content_paths=frozenset({DEFAULT_CONTENT_PATH, DEFAULT_PUBLIC_CV_PATH}),
)


def _sha(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _mock_browser_inputs(
    prep: AuthoritativeCandidatePreparationResult,
    *,
    storage: FileVaultStorage,
    source_rev: str,
    shot_dir: Path,
) -> tuple[str, dict[str, object], dict[str, str]]:
    cid, errs = verify_candidate_for_browser_qa(
        prep,
        vault_storage=storage,
        expected_portfolio_source_revision=source_rev,
    )
    assert not errs and cid is not None
    assert prep.portfolio_content is not None and prep.pdf_bytes is not None
    assert prep.portfolio_content.public_cv is not None
    html_bytes = render_candidate_preview_html(
        prep.portfolio_content,
        candidate_id=cid,
        cv_download_path=prep.portfolio_content.public_cv.download_path,
    ).encode("utf-8")
    cnt_bytes = prep.portfolio_content.canonical_json().encode("utf-8")
    exp = {
        "html_digest": _sha(html_bytes),
        "content_bytes_digest": _sha(cnt_bytes),
        "pdf_digest": _sha(prep.pdf_bytes),
    }
    shot_dir.mkdir(parents=True, exist_ok=True)
    viewports: list[dict[str, object]] = []
    for name, w, h in VIEWPORT_MATRIX:
        shot_bytes = f"mock-png-{cid}-{name}".encode()
        (shot_dir / f"{name}.png").write_bytes(shot_bytes)
        viewports.append(
            {
                "name": name,
                "width": w,
                "height": h,
                "horizontal_overflow": False,
                "broken_images": 0,
                "clipped_primary": False,
                "missing_required_sections": False,
                "screenshot_sha256": _sha(shot_bytes),
            }
        )
    report: dict[str, object] = {
        "browser_version": "chromium-161.0.8219.4",
        "fixture_id": "cand_preview_v1",
        "candidate_id": cid,
        "observed_html_digest": exp["html_digest"],
        "observed_content_digest": exp["content_bytes_digest"],
        "observed_cv_digest": exp["pdf_digest"],
        "cv_link_present": True,
        "viewports": viewports,
        "a11y": {
            "violations_count": 0,
            "violation_ids": [],
            "missing_alt_images": 0,
            "missing_form_labels": 0,
            "missing_landmarks": False,
            "heading_skip_detected": False,
            "keyboard_focus_visible": True,
            "tap_target_violations": 0,
            "manual_review_required": True,
        },
        "links": {
            "broken_internal_links": 0,
            "unsafe_url_schemes": 0,
            "unexpected_external_requests": 0,
            "private_document_exposed": False,
            "cv_download_ok": True,
            "cv_mime_type": "application/pdf",
            "cv_sha256": exp["pdf_digest"],
        },
        "negative_checks": {k: True for k in sorted(REQUIRED_NEGATIVE_CONTROLS)},
    }
    return cid, report, exp


def _setup_world(
    tmp_path: Path,
) -> tuple[
    FileVaultStorage,
    Path,
    MockGitHubNativeTransport,
    SyntheticReleaseAuthorities,
    AuthenticatedReleasePersistence,
]:
    vault = FileVaultStorage(tmp_path / "vault")
    vault.commit_bundle(
        build_synthetic_initial_vault_bundle(now=_T0, run_id="run_d2_init"),
        expected_revision="0",
    )
    init_content = PortfolioContent()
    repo_dir = create_synthetic_portfolio_repo(tmp_path / "portfolio", init_content)
    initial_files = {
        DEFAULT_CONTENT_PATH: init_content.canonical_json().encode("utf-8"),
        "index.html": (repo_dir / "index.html").read_bytes(),
        "src/App.tsx": (repo_dir / "src" / "App.tsx").read_bytes(),
        "src/index.css": (repo_dir / "src" / "index.css").read_bytes(),
    }
    transport = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_OID,
        initial_files=initial_files,
    )
    authorities = SyntheticReleaseAuthorities()
    rel_store = FileReleaseStorage(tmp_path / "release_store")
    rel_store.initialize(build_release_store_snapshot(revision=0, updated_at=_T0))
    persistence = AuthenticatedReleasePersistence(
        rel_store,
        receipt_authority=authorities.release_authority,
        expected_issuer_id="synth_release_issuer",
        expected_issuers_by_purpose={
            "release_approval": "synth_release_issuer",
            "deployment_authorization": "synth_release_issuer",
            "deployment_verification": "synth_http_verifier",
            "recovery_verification": "synth_recovery_issuer",
        },
        allow_synthetic=True,
    )
    return vault, repo_dir, transport, authorities, persistence


def _prepare_c1(
    tmp_path: Path,
    vault: FileVaultStorage,
    repo_dir: Path,
) -> AuthoritativeCandidatePreparationResult:
    prep = prepare_authoritative_candidate(
        run_id="run_d2_cand_001",
        vault_storage=vault,
        collector=build_synthetic_authoritative_collector("a" * 40),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        portfolio_source_revision=_BASE_OID,
        render_output_dir=tmp_path / "render_c1",
        for_production=False,
    )
    assert prep.status == "ready_for_browser_qa", prep.blockers
    return prep


def _prepare_c2(
    tmp_path: Path,
    vault: FileVaultStorage,
    repo_dir: Path,
    transport: MockGitHubNativeTransport,
    c1_commit_sha: str,
    t2: datetime,
) -> AuthoritativeCandidatePreparationResult:
    cur_b, cur_rev = vault.load_bundle()
    upd_claims = []
    new_approvals = list(cur_b.knowledge.approvals)
    for clm in cur_b.knowledge.claims:
        if clm.entity_id == "proj_cvpub01":
            c2 = clm.model_copy(
                update={"text": f"{clm.text} Verified v2 update.", "updated_at": t2}
            )
            upd_claims.append(c2)
            new_approvals.append(
                ApprovalRecord(
                    id="appr_d2_c2_clm_port",
                    target_id=c2.id,
                    target_digest=record_content_digest(c2),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=t2,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=t2,
                    updated_at=t2,
                )
            )
            new_approvals.append(
                ApprovalRecord(
                    id="appr_d2_c2_clm_cv",
                    target_id=c2.id,
                    target_digest=record_content_digest(c2),
                    destination=PublicationDestination.PUBLIC_CV,
                    decision="approved",
                    approved_at=t2,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=t2,
                    updated_at=t2,
                )
            )
        else:
            upd_claims.append(clm)
    snap2 = cur_b.knowledge.model_copy(update={"claims": upd_claims, "approvals": new_approvals})
    updated_bundle = cur_b.model_copy(update={"knowledge": snap2}).with_updated_manifest(
        revision=cur_b.manifest.revision + 1,
        updated_at=t2,
    )
    vault.commit_bundle(
        updated_bundle,
        expected_revision=cur_rev.revision_id,
    )
    c1_content_raw = transport.read_file(c1_commit_sha, DEFAULT_CONTENT_PATH)
    assert c1_content_raw is not None
    (repo_dir / DEFAULT_CONTENT_PATH).write_bytes(c1_content_raw)
    prep2 = prepare_authoritative_candidate(
        run_id="run_d2_cand_002",
        vault_storage=vault,
        collector=build_synthetic_authoritative_collector("b" * 40),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=t2,
        portfolio_source_revision=c1_commit_sha,
        render_output_dir=tmp_path / "render_c2",
        for_production=False,
    )
    assert prep2.status == "ready_for_browser_qa", prep2.blockers
    return prep2


def test_groups_a_i_j_k_full_two_candidate_publish_and_rollback(tmp_path: Path) -> None:
    """Groups A, I, J, K: genuine C1 publish, C2 post-deploy HTTP fail, forward rollback."""
    vault, repo_dir, transport, authorities, persistence = _setup_world(tmp_path)
    prep1 = _prepare_c1(tmp_path, vault, repo_dir)
    shot1 = tmp_path / "shots_c1"
    cid1, rep1, exp1 = _mock_browser_inputs(
        prep1, storage=vault, source_rev=_BASE_OID, shot_dir=shot1
    )

    h1, errs1 = build_candidate_release_binding(
        prep1,
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep1,
        expected_html_digest=exp1["html_digest"],
        expected_content_bytes_digest=exp1["content_bytes_digest"],
        screenshot_dir=shot1,
        evaluation_time=_T0,
        expected_browser_candidate_id=cid1,
        for_production=False,
    )
    assert h1 is not None and not errs1
    assert h1.original_core_qa_release_ready is False
    assert h1.final_qa_release_ready is True
    assert prep1.qa_report is not None and prep1.qa_report.release_ready is False
    assert h1.identity.release_id == derive_release_id_from_candidate_id(cid1)
    # DOCX remains privately verified and excluded from deployable artifacts.
    assert set(h1.artifact_bytes) == {DEFAULT_CONTENT_PATH, DEFAULT_PUBLIC_CV_PATH}

    out1 = execute_authenticated_candidate_release(
        handoff=h1,
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        evaluation_time=_T0,
        deployment_identifier="dep_d2_001",
        event_prefix="e1",
        for_production=False,
    )
    assert out1.status == "published"
    assert out1.persisted_state == ReleaseState.PUBLISHED
    assert out1.http_verified is True
    assert out1.last_verified_release_id == h1.identity.release_id
    assert out1.target_commit_sha is not None and out1.target_commit_sha != _BASE_OID
    c1_commit = out1.target_commit_sha
    c1_rel = h1.identity.release_id

    # Verify unrelated presentation files preserved and actual PDF/content landed.
    for p in _PRESERVED:
        assert transport.read_file(c1_commit, p) == transport.read_file(_BASE_OID, p)
    assert transport.read_file(c1_commit, DEFAULT_PUBLIC_CV_PATH) == prep1.pdf_bytes

    # Candidate 2 on top of Candidate 1 HEAD with controlled post-deploy HTTP 503.
    t2 = _T0 + timedelta(minutes=5)
    prep2 = _prepare_c2(tmp_path, vault, repo_dir, transport, c1_commit, t2)
    shot2 = tmp_path / "shots_c2"
    cid2, rep2, exp2 = _mock_browser_inputs(
        prep2, storage=vault, source_rev=c1_commit, shot_dir=shot2
    )
    assert cid2 != cid1
    h2, errs2 = build_candidate_release_binding(
        prep2,
        vault_storage=vault,
        expected_portfolio_source_revision=c1_commit,
        browser_report=rep2,
        expected_html_digest=exp2["html_digest"],
        expected_content_bytes_digest=exp2["content_bytes_digest"],
        screenshot_dir=shot2,
        evaluation_time=t2,
        previous_release_id=c1_rel,
        expected_browser_candidate_id=cid2,
        for_production=False,
    )
    assert h2 is not None and not errs2

    out2 = execute_authenticated_candidate_release(
        handoff=h2,
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        evaluation_time=t2,
        deployment_identifier="dep_d2_002",
        event_prefix="e2",
        http_fail_cv_status=503,
        for_production=False,
    )
    assert out2.status == "verification_failed"
    assert out2.persisted_state == ReleaseState.VERIFYING
    assert out2.http_verified is False
    assert out2.last_verified_release_id == c1_rel
    assert out2.target_commit_sha is not None and out2.target_commit_sha != c1_commit

    rb2 = execute_authenticated_candidate_rollback(
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        failing_release_id=h2.identity.release_id,
        incident_reference="inc_d2_002",
        content_repo_path=DEFAULT_CONTENT_PATH,
        cv_repo_path=DEFAULT_PUBLIC_CV_PATH,
        cv_url_path=h2.cv_url_path,
        preserved_presentation_paths=_PRESERVED,
        evaluation_time=t2,
        for_production=False,
    )
    assert rb2.status == "restored"
    assert rb2.persisted_state == ReleaseState.RESTORED
    assert rb2.rollback_commit_sha not in {c1_commit, out2.target_commit_sha}
    assert rb2.last_verified_release_id == c1_rel
    assert rb2.unrelated_presentation_preserved is True
    assert rb2.rollback_commit_sha is not None
    assert transport.read_file(rb2.rollback_commit_sha, DEFAULT_CONTENT_PATH) == (
        transport.read_file(c1_commit, DEFAULT_CONTENT_PATH)
    )
    assert transport.read_file(rb2.rollback_commit_sha, DEFAULT_PUBLIC_CV_PATH) == (
        transport.read_file(c1_commit, DEFAULT_PUBLIC_CV_PATH)
    )


def test_groups_b_c_d_e_m_handoff_and_production_rejections(tmp_path: Path) -> None:
    """Groups B, C, D, E, M: identity, revision, byte tampering, and production rejection."""
    vault, repo_dir, transport, authorities, persistence = _setup_world(tmp_path)
    prep = _prepare_c1(tmp_path, vault, repo_dir)
    shot = tmp_path / "shots"
    cid, rep, exp = _mock_browser_inputs(prep, storage=vault, source_rev=_BASE_OID, shot_dir=shot)

    # Group M: production mode unconditionally rejected with zero writes.
    with pytest.raises(ReleaseError) as exc_id:
        derive_release_id_from_candidate_id("bad_candidate_id")
    assert exc_id.value.code == "CANDIDATE_ID_INVALID"

    _, prod_errs = build_candidate_release_binding(
        prep,
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        for_production=True,
    )
    assert "production_publishing_disabled" in prod_errs

    # Group D: non-OID placeholder revision rejected.
    _, rev_errs = build_candidate_release_binding(
        prep,
        vault_storage=vault,
        expected_portfolio_source_revision="rev_port_synth_001",
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        for_production=False,
    )
    assert "portfolio_source_revision_not_git_oid" in rev_errs

    # Group B: missing/release_ready core QA rejected.
    _, no_qa_errs = build_candidate_release_binding(
        prep.model_copy(update={"qa_report": None}),
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        for_production=False,
    )
    assert "core_qa_report_missing" in no_qa_errs

    assert prep.qa_report is not None
    _, rr_errs = build_candidate_release_binding(
        prep.model_copy(
            update={"qa_report": prep.qa_report.model_copy(update={"release_ready": True})}
        ),
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        for_production=False,
    )
    assert "core_qa_must_not_be_release_ready" in rr_errs

    # Group C: browser candidate ID / release ID mismatch rejected.
    _, cid_errs = build_candidate_release_binding(
        prep,
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        expected_browser_candidate_id="cand_" + "0" * 16,
        for_production=False,
    )
    assert "browser_candidate_id_mismatch" in cid_errs

    _, rel_errs = build_candidate_release_binding(
        prep,
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        expected_release_id="rel_" + "0" * 16,
        for_production=False,
    )
    assert "release_id_mismatch" in rel_errs

    # Group E: tampered PDF and DOCX bytes rejected before release binding.
    _, pdf_errs = build_candidate_release_binding(
        prep.model_copy(update={"pdf_bytes": b"%PDF-1.4\ntampered\n%%EOF\n"}),
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        for_production=False,
    )
    assert "cv_pdf_digest_mismatch" in pdf_errs

    _, docx_errs = build_candidate_release_binding(
        prep.model_copy(update={"docx_bytes": b"tampered-docx"}),
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        for_production=False,
    )
    assert "cv_docx_digest_mismatch" in docx_errs

    # Valid handoff + Group M production rejection on release & rollback entry points.
    handoff, h_errs = build_candidate_release_binding(
        prep,
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        for_production=False,
    )
    assert handoff is not None and not h_errs

    with pytest.raises(ReleaseError) as exc_rel:
        execute_authenticated_candidate_release(
            handoff=handoff,
            persistence=persistence,
            transport=transport,
            target_config=_TARGET_CFG,
            authorities=authorities,
            evaluation_time=_T0,
            deployment_identifier="dep_prod_blk",
            for_production=True,
        )
    assert exc_rel.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    with pytest.raises(ReleaseError) as exc_rb:
        execute_authenticated_candidate_rollback(
            persistence=persistence,
            transport=transport,
            target_config=_TARGET_CFG,
            authorities=authorities,
            failing_release_id=handoff.identity.release_id,
            incident_reference="inc_prod_blk",
            content_repo_path=DEFAULT_CONTENT_PATH,
            cv_repo_path=DEFAULT_PUBLIC_CV_PATH,
            cv_url_path=handoff.cv_url_path,
            preserved_presentation_paths=_PRESERVED,
            evaluation_time=_T0,
            for_production=True,
        )
    assert exc_rb.value.code == "PRODUCTION_PUBLISHING_DISABLED"


def test_groups_f_g_h_receipt_approval_and_native_prep_rejections(tmp_path: Path) -> None:
    """Groups F, G, H: cross-candidate QA receipt, bad approval, bad native prep digest."""
    vault, repo_dir, transport, authorities, persistence = _setup_world(tmp_path)
    prep = _prepare_c1(tmp_path, vault, repo_dir)
    shot = tmp_path / "shots"
    _, rep, exp = _mock_browser_inputs(prep, storage=vault, source_rev=_BASE_OID, shot_dir=shot)
    handoff, h_errs = build_candidate_release_binding(
        prep,
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        for_production=False,
    )
    assert handoff is not None and not h_errs

    # Group C: mutated identity binding rejected.
    bad_id = handoff.identity.model_copy(update={"release_id": "rel_" + "f" * 16})
    out_id = execute_authenticated_candidate_release(
        handoff=handoff.model_copy(update={"identity": bad_id}),
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        evaluation_time=_T0,
        deployment_identifier="dep_bad_id",
        for_production=False,
    )
    assert out_id.status == "blocked"
    assert "candidate_release_identity_mismatch" in out_id.blockers

    # Group F: cross-candidate / wrong-release QA execution receipt rejected.
    wrong_rel = "rel_" + "9" * 16
    bad_qa_env = authorities.qa_authority.issue_receipt(
        receipt_id="rcpt_qa_wrong_001",
        purpose="qa_execution",
        issuer_id="synth_qa_exec_issuer",
        key_id="k_qa_exec_v1",
        release_id=wrong_rel,
        payload_digest=handoff.final_qa_report.report_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    bad_exec = TrustedExecutionReceipt(
        execution_id="exec_wrong_001",
        report_digest=handoff.final_qa_report.report_digest,
        snapshot_digest=handoff.final_qa_report.bindings.snapshot_digest,
        candidate_id=wrong_rel,
        evidence_classification="synthetic",
        verifier_kind="independent_reexecution",
        verified_at=_T0,
    )
    out_f = execute_authenticated_candidate_release(
        handoff=handoff,
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        evaluation_time=_T0,
        deployment_identifier="dep_bad_qa",
        qa_receipt_override=(bad_exec, bad_qa_env),
        for_production=False,
    )
    assert out_f.status == "blocked"
    assert "execution_receipt_candidate_mismatch" in out_f.blockers

    # Group G: unauthorized approver blocked before APPROVED.
    bad_appr = ReleaseApprovalSubmission(
        approval_id="appr_unauth_001",
        release_id=handoff.identity.release_id,
        approver="rogue_user",
        decision="approved",
        input_snapshot_digest=handoff.binding.input_snapshot_digest,
        expected_portfolio_revision=handoff.binding.expected_portfolio_revision,
        approved_content_digest=handoff.binding.approved_content_digest,
        cv_pdf_digest=handoff.binding.cv_pdf_digest,
        public_asset_digests=dict(handoff.binding.public_asset_digests),
        qa_report_digest=handoff.binding.qa_report_digest,
        approved_at=_T0,
        evidence_classification="synthetic",
    )
    out_g = execute_authenticated_candidate_release(
        handoff=handoff,
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        evaluation_time=_T0,
        deployment_identifier="dep_bad_appr",
        event_prefix="eg",
        approval_override=bad_appr,
        approval_verifier=SyntheticApprovalIssuerVerifier(accept=False),
        for_production=False,
    )
    assert out_g.status == "blocked"
    assert "unauthorized_approver" in out_g.blockers
    assert out_g.persisted_state == ReleaseState.AWAITING_APPROVAL

    # Group H: native preparation digest mismatch rejected by execute_native_atomic_deployment.
    _, _, transport_h, authorities_h, persistence_h = _setup_world(tmp_path / "h_sub")
    with pytest.raises(ReleaseError):
        execute_authenticated_candidate_release(
            handoff=handoff,
            persistence=persistence_h,
            transport=transport_h,
            target_config=_TARGET_CFG,
            authorities=authorities_h,
            evaluation_time=_T0,
            deployment_identifier="dep_bad_prep",
            event_prefix="eh",
            native_prep_digest_override=sha256_bytes(b"wrong-native-prep"),
            for_production=False,
        )


def test_group_l_rollback_tampered_prior_and_http_transport_branches(tmp_path: Path) -> None:
    """Group L: tampered prior artifacts, bad recovery evidence, and HTTP 404/corrupt branches."""
    vault, repo_dir, transport, authorities, persistence = _setup_world(tmp_path)
    prep1 = _prepare_c1(tmp_path, vault, repo_dir)
    shot1 = tmp_path / "shots_c1"
    cid1, rep1, exp1 = _mock_browser_inputs(
        prep1, storage=vault, source_rev=_BASE_OID, shot_dir=shot1
    )
    h1, _ = build_candidate_release_binding(
        prep1,
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep1,
        expected_html_digest=exp1["html_digest"],
        expected_content_bytes_digest=exp1["content_bytes_digest"],
        screenshot_dir=shot1,
        evaluation_time=_T0,
        expected_browser_candidate_id=cid1,
        for_production=False,
    )
    assert h1 is not None
    # Rollback blocked when no prior/failing release exists.
    blk = execute_authenticated_candidate_rollback(
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        failing_release_id=h1.identity.release_id,
        incident_reference="inc_missing",
        content_repo_path=DEFAULT_CONTENT_PATH,
        cv_repo_path=DEFAULT_PUBLIC_CV_PATH,
        cv_url_path=h1.cv_url_path,
        preserved_presentation_paths=_PRESERVED,
        evaluation_time=_T0,
        for_production=False,
    )
    assert blk.status == "blocked"

    out1 = execute_authenticated_candidate_release(
        handoff=h1,
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        evaluation_time=_T0,
        deployment_identifier="dep_l_001",
        event_prefix="l1",
        for_production=False,
    )
    assert out1.status == "published" and out1.target_commit_sha is not None

    # Exercise NativeCommitHttpTransport corrupt content & 404 branches.
    http_corrupt = NativeCommitHttpTransport(
        provider=transport,
        repository=_REPO,
        branch=_BRANCH,
        content_repo_path=DEFAULT_CONTENT_PATH,
        content_url_path="/data/content.json",
        cv_repo_path="missing/file.pdf",
        cv_url_path="/missing.pdf",
        active_deployment_id="dep_l_001",
        corrupt_content_bytes=True,
    )
    resp_c = http_corrupt.fetch(
        url="https://portfolio.example.dev/data/content.json",
        headers={},
        timeout_seconds=5.0,
        max_bytes=100_000,
    )
    assert resp_c.body == b'{"corrupted":true}'
    resp_404 = http_corrupt.fetch(
        url="https://portfolio.example.dev/missing.pdf",
        headers={},
        timeout_seconds=5.0,
        max_bytes=100_000,
    )
    assert resp_404.status_code == 404

    # SyntheticPriorContentAuthorizer check.
    assert not SyntheticPriorContentAuthorizer(authorized=False).is_prior_content_authorized(
        prior_release_id=h1.identity.release_id, prior_binding=h1.binding
    )

    t2 = _T0 + timedelta(minutes=5)
    prep2 = _prepare_c2(tmp_path, vault, repo_dir, transport, out1.target_commit_sha, t2)
    shot2 = tmp_path / "shots_c2"
    cid2, rep2, exp2 = _mock_browser_inputs(
        prep2, storage=vault, source_rev=out1.target_commit_sha, shot_dir=shot2
    )
    h2, _ = build_candidate_release_binding(
        prep2,
        vault_storage=vault,
        expected_portfolio_source_revision=out1.target_commit_sha,
        browser_report=rep2,
        expected_html_digest=exp2["html_digest"],
        expected_content_bytes_digest=exp2["content_bytes_digest"],
        screenshot_dir=shot2,
        evaluation_time=t2,
        previous_release_id=h1.identity.release_id,
        expected_browser_candidate_id=cid2,
        for_production=False,
    )
    assert h2 is not None
    out2 = execute_authenticated_candidate_release(
        handoff=h2,
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        evaluation_time=t2,
        deployment_identifier="dep_l_002",
        event_prefix="l2",
        http_corrupt_content=True,
        for_production=False,
    )
    assert out2.status == "verification_failed"

    # Tampered prior artifact bytes rejected before ROLLING_BACK commit.
    with pytest.raises(ReleaseError) as exc_prior:
        execute_authenticated_candidate_rollback(
            persistence=persistence,
            transport=transport,
            target_config=_TARGET_CFG,
            authorities=authorities,
            failing_release_id=h2.identity.release_id,
            incident_reference="inc_tamper",
            content_repo_path=DEFAULT_CONTENT_PATH,
            cv_repo_path=DEFAULT_PUBLIC_CV_PATH,
            cv_url_path=h2.cv_url_path,
            preserved_presentation_paths=_PRESERVED,
            evaluation_time=t2,
            prior_artifact_bytes_override={
                DEFAULT_CONTENT_PATH: b"{}",
                DEFAULT_PUBLIC_CV_PATH: b"%PDF-1.4\nbad\n%%EOF\n",
            },
            for_production=False,
        )
    assert exc_prior.value.code == "PRIOR_ARTIFACT_INVENTORY_MISMATCH"

    # Tampered recovery evidence forces RECOVERY_REQUIRED instead of RESTORED.
    bad_rec = RecoveryVerificationEvidence(
        failing_release_id=h2.identity.release_id,
        prior_release_id=h1.identity.release_id,
        prior_binding_digest=_sha(b"bad-bind"),
        prior_manifest_digest=_sha(b"bad-man"),
        incident_reference="inc_bad_rec",
        deployment_target=_TARGET_CFG.deployment_target,
        target_commit_sha=out1.target_commit_sha,
        deployment_identifier="dep_l_001",
        observed_content_digest=_sha(b"bad-cnt"),
        observed_cv_sha256=_sha(b"bad-cv"),
        observed_artifact_digests={},
        site_http_status=503,
        cv_http_status=503,
        verified_at=t2,
        evidence_classification="synthetic",
        verifier_id="synth_recovery_issuer",
    )
    rr_out = execute_authenticated_candidate_rollback(
        persistence=persistence,
        transport=transport,
        target_config=_TARGET_CFG,
        authorities=authorities,
        failing_release_id=h2.identity.release_id,
        incident_reference="inc_bad_rec",
        content_repo_path=DEFAULT_CONTENT_PATH,
        cv_repo_path=DEFAULT_PUBLIC_CV_PATH,
        cv_url_path=h2.cv_url_path,
        preserved_presentation_paths=_PRESERVED,
        evaluation_time=t2,
        recovery_evidence_override=bad_rec,
        for_production=False,
    )
    assert rr_out.status == "recovery_required"
    assert rr_out.persisted_state == ReleaseState.RECOVERY_REQUIRED
    assert rr_out.last_verified_release_id == h1.identity.release_id


def test_group_k_release_init_and_purpose_specific_issuer_policy(tmp_path: Path) -> None:
    """Group K: empty init/reload, duplicate-init rejection, and purpose-specific issuers."""
    authorities = SyntheticReleaseAuthorities()
    rel_store = FileReleaseStorage(tmp_path / "issuer_store")
    rel_store.initialize(build_release_store_snapshot(revision=0, updated_at=_T0))
    reloaded = rel_store.load_snapshot()
    assert reloaded.revision == 0
    assert reloaded.last_verified_release_id is None
    assert reloaded.lifecycles == {}

    with pytest.raises(StorageError):
        rel_store.initialize(build_release_store_snapshot(revision=0, updated_at=_T0))

    # Empty or invalid purpose policy rejected at construction.
    with pytest.raises(ValueError):
        AuthenticatedReleasePersistence(
            rel_store,
            receipt_authority=authorities.release_authority,
            expected_issuer_id="synth_release_issuer",
            expected_issuers_by_purpose={},
            allow_synthetic=True,
        )
    with pytest.raises(ValueError):
        AuthenticatedReleasePersistence(
            rel_store,
            receipt_authority=authorities.release_authority,
            expected_issuer_id="synth_release_issuer",
            expected_issuers_by_purpose={"release_approval": "   "},
            allow_synthetic=True,
        )

    # Caller dict mutation after construction cannot alter trusted policy.
    caller_policy: dict[
        str,
        str,
    ] = {"release_approval": "synth_release_issuer"}
    scoped = AuthenticatedReleasePersistence(
        rel_store,
        receipt_authority=authorities.release_authority,
        expected_issuer_id="synth_release_issuer",
        expected_issuers_by_purpose={
            "release_approval": caller_policy["release_approval"],
        },
        allow_synthetic=True,
    )
    caller_policy["release_approval"] = "rogue_issuer"
    assert scoped._expected_issuer_for("release_approval") == "synth_release_issuer"
    with pytest.raises(ReleaseError) as exc_missing:
        scoped._expected_issuer_for("deployment_verification")
    assert exc_missing.value.code == "ISSUER_POLICY_MISSING_FOR_PURPOSE"

    # Single-issuer backward compatibility remains intact when policy map is omitted.
    legacy = AuthenticatedReleasePersistence(
        rel_store,
        receipt_authority=authorities.release_authority,
        expected_issuer_id="synth_release_issuer",
        allow_synthetic=True,
    )
    assert legacy._expected_issuer_for("release_approval") == "synth_release_issuer"
    assert legacy._expected_issuer_for("deployment_verification") == "synth_release_issuer"

    # Cross-issuer rejection: valid signature from synth_http_verifier cannot pass when
    # persistence expects synth_release_issuer for deployment_verification.
    vault, repo_dir, transport, auth2, _ = _setup_world(tmp_path / "cross_issuer")
    prep = _prepare_c1(tmp_path / "cross_issuer", vault, repo_dir)
    shot = tmp_path / "cross_issuer" / "shots"
    cid, rep, exp = _mock_browser_inputs(prep, storage=vault, source_rev=_BASE_OID, shot_dir=shot)
    h1, _ = build_candidate_release_binding(
        prep,
        vault_storage=vault,
        expected_portfolio_source_revision=_BASE_OID,
        browser_report=rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        screenshot_dir=shot,
        evaluation_time=_T0,
        expected_browser_candidate_id=cid,
        for_production=False,
    )
    assert h1 is not None
    bad_store = FileReleaseStorage(tmp_path / "cross_issuer" / "bad_rel_store")
    bad_store.initialize(build_release_store_snapshot(revision=0, updated_at=_T0))
    mismatched_persistence = AuthenticatedReleasePersistence(
        bad_store,
        receipt_authority=auth2.release_authority,
        expected_issuer_id="synth_release_issuer",
        expected_issuers_by_purpose={
            "release_approval": "synth_release_issuer",
            "deployment_authorization": "synth_release_issuer",
            "deployment_verification": "synth_release_issuer",
            "recovery_verification": "synth_recovery_issuer",
        },
        allow_synthetic=True,
    )
    with pytest.raises(ReleaseError) as exc_ver:
        execute_authenticated_candidate_release(
            handoff=h1,
            persistence=mismatched_persistence,
            transport=transport,
            target_config=_TARGET_CFG,
            authorities=auth2,
            evaluation_time=_T0,
            deployment_identifier="dep_cross_iss",
            event_prefix="ci",
            for_production=False,
        )
    assert exc_ver.value.code == "VERIFICATION_RECEIPT_INVALID"
    assert bad_store.load_snapshot().last_verified_release_id is None
