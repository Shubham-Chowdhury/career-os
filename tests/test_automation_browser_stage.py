"""Groups A-L tests for candidate-bound browser QA and final synthetic QA report (`016-D1`)."""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

from careeros.automation.browser_stage import (
    finalize_candidate_browser_qa,
    render_candidate_preview_html,
    start_candidate_browser_fixture_server,
    verify_candidate_for_browser_qa,
)
from careeros.automation.candidate import (
    AuthoritativeCandidatePreparationResult,
    build_synthetic_authoritative_collector,
    build_synthetic_initial_vault_bundle,
    create_synthetic_portfolio_repo,
    prepare_authoritative_candidate,
)
from careeros.cv.models import ContactDisclosurePolicy
from careeros.portfolio.models import (
    PortfolioAchievement,
    PortfolioCertification,
    PortfolioContent,
    PortfolioEducation,
    PortfolioProject,
    PortfolioPublicCV,
    PortfolioSkill,
)
from careeros.qa.browser import REQUIRED_NEGATIVE_CONTROLS, VIEWPORT_MATRIX
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QAGateResult,
    QAGateStatus,
    QAStatus,
    TrustedExecutionReceipt,
    compute_qa_report_digest,
    verify_trusted_qa_report,
)
from careeros.release.receipts import (
    HmacReceiptAuthority,
    HmacReceiptVerifierAdapter,
    SigningKeyPolicy,
)
from careeros.vault.store import FileVaultStorage

_T0 = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
_HEAD_SHA = "a" * 40
_PORTFOLIO_REV = "rev_port_d1_001"
_POLICY = ContactDisclosurePolicy(include_public_emails=["public@example.dev"])


def _sha(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _prepare_real_candidate(
    tmp_path: Path,
) -> tuple[FileVaultStorage, AuthoritativeCandidatePreparationResult]:
    storage = FileVaultStorage(tmp_path / "vault")
    initial = build_synthetic_initial_vault_bundle(now=_T0, run_id="run_d1_init")
    storage.commit_bundle(initial, expected_revision="0")
    repo_dir = create_synthetic_portfolio_repo(tmp_path / "portfolio", PortfolioContent())
    prep = prepare_authoritative_candidate(
        run_id="run_d1_cand_001",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        portfolio_source_revision=_PORTFOLIO_REV,
        render_output_dir=tmp_path / "render_out",
        for_production=False,
    )
    assert prep.status == "ready_for_browser_qa", prep.blockers
    return storage, prep


def _valid_browser_report(
    *,
    candidate_id: str,
    exp: dict[str, str],
    shot_dir: Path | None = None,
    browser_version: str = "chromium-161.0.8219.4",
) -> dict[str, object]:
    viewports: list[dict[str, object]] = []
    for name, w, h in VIEWPORT_MATRIX:
        shot_bytes = f"fake-png-{name}".encode()
        if shot_dir is not None:
            shot_dir.mkdir(parents=True, exist_ok=True)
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
    return {
        "browser_version": browser_version,
        "fixture_id": "cand_preview_v1",
        "candidate_id": candidate_id,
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


def test_group_a_d_i_j_k_full_candidate_browser_qa_and_final_report(tmp_path: Path) -> None:
    storage, prep = _prepare_real_candidate(tmp_path)
    assert prep.qa_report is not None and prep.qa_report.release_ready is False
    assert prep.portfolio_content is not None and prep.pdf_bytes is not None
    assert prep.portfolio_content.public_cv is not None

    cid, errs = verify_candidate_for_browser_qa(
        prep, vault_storage=storage, expected_portfolio_source_revision=_PORTFOLIO_REV
    )
    assert not errs and cid is not None and cid.startswith("cand_")

    # Deterministic ID
    cid2, _ = verify_candidate_for_browser_qa(
        prep, vault_storage=storage, expected_portfolio_source_revision=_PORTFOLIO_REV
    )
    assert cid == cid2

    shot_dir = tmp_path / "shots"
    exp = {
        "html_digest": _sha(
            render_candidate_preview_html(
                prep.portfolio_content,
                candidate_id=cid,
                cv_download_path=prep.portfolio_content.public_cv.download_path,
            ).encode("utf-8")
        ),
        "content_bytes_digest": _sha(prep.portfolio_content.canonical_json().encode("utf-8")),
        "pdf_digest": _sha(prep.pdf_bytes),
    }
    report = _valid_browser_report(candidate_id=cid, exp=exp, shot_dir=shot_dir)
    stage_res = finalize_candidate_browser_qa(
        prep,
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
        browser_report=report,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        evaluation_time=_T0,
        screenshot_dir=shot_dir,
    )
    assert stage_res.status == "synthetic_qa_complete", stage_res.blockers
    assert stage_res.final_qa_report is not None
    assert stage_res.browser_evidence is not None
    assert stage_res.original_core_qa_release_ready is False
    assert stage_res.production_publishing_enabled is False
    assert stage_res.external_mutation_performed is False
    assert stage_res.release_receipts_issued is False

    # Group I: original core report remains untouched with release_ready=False
    assert prep.qa_report.release_ready is False
    assert prep.qa_report.status == QAStatus.CORE_PASSED

    # Group J: all 10 automated gates PASS in new synthetic final QA report
    final = stage_res.final_qa_report
    assert final.status == QAStatus.RELEASE_READY
    assert final.core_qa_passed is True
    assert final.release_ready is True
    assert final.evidence_classification == "synthetic"
    assert final.bindings == prep.qa_report.bindings
    gmap = {g.gate_id: g for g in final.gates}
    for gid in (*REQUIRED_CORE_GATE_IDS, *REQUIRED_BROWSER_GATE_IDS):
        assert gmap[gid].status == QAGateStatus.PASS
    for gid in REQUIRED_BROWSER_GATE_IDS:
        assert gmap[gid].details["candidate_id"] == cid
        assert gmap[gid].details["observed_html_digest"] == exp["html_digest"]

    # Group K (FIX-001 Case A): missing execution receipt rejected
    ok_no_rcpt, no_rcpt_errs = verify_trusted_qa_report(
        final,
        expected_bindings=final.bindings,
        expected_candidate_id=cid,
        allow_synthetic=False,
    )
    assert not ok_no_rcpt
    assert "missing_trusted_execution_receipt" in no_rcpt_errs

    # Group K (FIX-001 Case B): authenticated synthetic QA execution receipt
    issuer_id = "synth_qa_d1a_issuer"
    # AuthenticatedReceiptEnvelope.release_id requires the ^rel_ prefix, and
    # HmacReceiptVerifierAdapter checks receipt.candidate_id == expected_release_id.
    receipt_release_id = f"rel_{cid}"
    auth = HmacReceiptAuthority(
        {"k1": b"synthetic-32-byte-signing-key-d1a-001"},
        key_policies={
            "k1": SigningKeyPolicy(
                key_id="k1",
                authorized_issuers=frozenset({issuer_id}),
                authorized_purposes=frozenset({"qa_execution"}),
            )
        },
    )
    env = auth.issue_receipt(
        receipt_id="rcpt_qa_d1a_001",
        purpose="qa_execution",
        issuer_id=issuer_id,
        key_id="k1",
        release_id=receipt_release_id,
        payload_digest=final.report_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=2),
    )
    exec_receipt = TrustedExecutionReceipt(
        execution_id="exec_d1a_001",
        report_digest=final.report_digest,
        snapshot_digest=final.bindings.snapshot_digest,
        candidate_id=receipt_release_id,
        evidence_classification="synthetic",
        verifier_kind="independent_reexecution",
        verified_at=_T0,
    )
    verifier = HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=env,
        expected_issuer_id=issuer_id,
        expected_release_id=receipt_release_id,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    ok_synth, synth_errs = verify_trusted_qa_report(
        final,
        expected_bindings=final.bindings,
        execution_receipt=exec_receipt,
        receipt_verifier=verifier,
        expected_candidate_id=receipt_release_id,
        allow_synthetic=True,
    )
    assert ok_synth and synth_errs == []

    verifier_prod = HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=env,
        expected_issuer_id=issuer_id,
        expected_release_id=receipt_release_id,
        evaluation_time=_T0,
        allow_synthetic=False,
    )
    ok_prod, prod_errs = verify_trusted_qa_report(
        final,
        expected_bindings=final.bindings,
        execution_receipt=exec_receipt,
        receipt_verifier=verifier_prod,
        expected_candidate_id=receipt_release_id,
        allow_synthetic=False,
    )
    assert not ok_prod
    assert "synthetic_evidence_not_production_authorized" in prod_errs


def test_group_b_c_html_escaping_loopback_routes_and_cleanup() -> None:
    pdf_bytes = b"%PDF-1.4\n%real-loopback\n%%EOF\n"
    content = PortfolioContent(
        projects=[
            PortfolioProject(
                id="proj_esc01",
                title="<script>alert(1)</script> Engine",
                summary="Safe & sound <b>desc</b>",
                github_url="javascript:alert(2)",
            )
        ],
        certifications=[
            PortfolioCertification(id="cert_esc01", title="Cloud <Cert>", issuer="Guild & Co")
        ],
        skills=[PortfolioSkill(id="skill_esc01", name="Python & SQL", category="language")],
        achievements=[PortfolioAchievement(id="ach_esc01", title="Top <1%>", year=2025)],
        educations=[PortfolioEducation(id="edu_esc01", institution="Uni <X>", program="BSc")],
        public_cv=PortfolioPublicCV(
            artifact_id="cvpub_esc01",
            sha256=_sha(pdf_bytes),
            download_path="public/cv/resume.pdf",
        ),
    )
    rendered = render_candidate_preview_html(
        content, candidate_id="cand_esc_01", cv_download_path="public/cv/resume.pdf"
    )
    assert "<script>" not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "javascript:alert(2)" not in rendered
    assert "Cloud &lt;Cert&gt;" in rendered
    assert "Python &amp; SQL" in rendered
    assert "Top &lt;1%&gt;" in rendered
    assert "Uni &lt;X&gt;" in rendered

    server, thread, url, exp = start_candidate_browser_fixture_server(
        content=content,
        pdf_bytes=pdf_bytes,
        candidate_id="cand_esc_01",
        cv_download_path="public/cv/resume.pdf",
    )
    try:
        with urllib.request.urlopen(url + "/") as r_html:
            assert r_html.status == 200
            assert _sha(r_html.read()) == exp["html_digest"]
        with urllib.request.urlopen(url + "/data/content.json") as r_cnt:
            assert r_cnt.status == 200
            assert _sha(r_cnt.read()) == exp["content_bytes_digest"]
        with urllib.request.urlopen(url + exp["cv_url_path"]) as r_pdf:
            assert r_pdf.status == 200
            assert r_pdf.headers.get("Content-Type") == "application/pdf"
            assert r_pdf.read() == pdf_bytes
        with urllib.request.urlopen(url + "/negative/bad-cv") as r_bad:
            assert r_bad.status == 200
            assert r_bad.headers.get("Content-Type") == "text/plain"
        with urllib.request.urlopen(url + "/negative/overflow") as r_ov:
            assert r_ov.status == 200
        for priv in ("/cv/private.pdf", "/cv/resume.docx", "/vault/state.json", "/unknown"):
            try:
                urllib.request.urlopen(url + priv)
                raise AssertionError(f"Expected 404 for {priv}")
            except urllib.error.HTTPError as exc:
                assert exc.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert not thread.is_alive()


def test_group_e_f_g_h_l_verification_and_browser_rejections(tmp_path: Path) -> None:
    storage, prep = _prepare_real_candidate(tmp_path)
    assert prep.portfolio_content is not None and prep.pdf_bytes is not None
    assert prep.portfolio_content.public_cv is not None

    # Group E: not-ready & missing artifacts blocked
    blk_prep = AuthoritativeCandidatePreparationResult(run_id="run_blk", status="blocked")
    assert verify_candidate_for_browser_qa(
        blk_prep, vault_storage=storage, expected_portfolio_source_revision=_PORTFOLIO_REV
    )[1] == ["candidate_not_ready_for_browser_qa"]

    miss_art = prep.model_copy(update={"pdf_bytes": None})
    assert verify_candidate_for_browser_qa(
        miss_art, vault_storage=storage, expected_portfolio_source_revision=_PORTFOLIO_REV
    )[1] == ["candidate_artifacts_or_metadata_missing"]

    # Wrong portfolio revision & tampered PDF bytes detected
    _, rev_errs = verify_candidate_for_browser_qa(
        prep, vault_storage=storage, expected_portfolio_source_revision="wrong_rev"
    )
    assert "portfolio_source_revision_mismatch" in rev_errs

    tamp_pdf = prep.model_copy(update={"pdf_bytes": prep.pdf_bytes + b"bad"})
    _, pdf_errs = verify_candidate_for_browser_qa(
        tamp_pdf, vault_storage=storage, expected_portfolio_source_revision=_PORTFOLIO_REV
    )
    assert "cv_pdf_digest_mismatch" in pdf_errs

    # Group F/G/H: digest mismatch, missing cv link, tampered screenshot, stale time, placeholder
    cid, _ = verify_candidate_for_browser_qa(
        prep, vault_storage=storage, expected_portfolio_source_revision=_PORTFOLIO_REV
    )
    assert cid is not None
    shot_dir = tmp_path / "shots_bad"
    exp = {
        "html_digest": _sha(
            render_candidate_preview_html(
                prep.portfolio_content,
                candidate_id=cid,
                cv_download_path=prep.portfolio_content.public_cv.download_path,
            ).encode("utf-8")
        ),
        "content_bytes_digest": _sha(prep.portfolio_content.canonical_json().encode("utf-8")),
        "pdf_digest": _sha(prep.pdf_bytes),
    }
    bad_rep = _valid_browser_report(
        candidate_id="cand_wrong",
        exp=exp,
        shot_dir=shot_dir,
        browser_version="chromium-playwright",
    )
    bad_rep["observed_html_digest"] = _sha(b"wrong-html")
    bad_rep["observed_content_digest"] = _sha(b"wrong-content")
    bad_rep["observed_cv_digest"] = _sha(b"wrong-cv")
    bad_rep["cv_link_present"] = False
    (shot_dir / "desktop.png").write_bytes(b"tampered-png")
    (shot_dir / "mobile.png").unlink()

    res_bad = finalize_candidate_browser_qa(
        prep,
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
        browser_report=bad_rep,
        expected_html_digest=exp["html_digest"],
        expected_content_bytes_digest=exp["content_bytes_digest"],
        evaluation_time=_T0 + timedelta(hours=48),
        screenshot_dir=shot_dir,
    )
    assert res_bad.status == "blocked"
    for expected_code in (
        "browser_report_candidate_id_mismatch",
        "browser_observed_html_digest_mismatch",
        "browser_observed_content_digest_mismatch",
        "browser_observed_cv_digest_mismatch",
        "browser_cv_link_missing",
        "screenshot_file_tampered:desktop",
        "screenshot_file_missing:mobile",
        "browser_version_placeholder_rejected",
    ):
        assert expected_code in res_bad.blockers

    # Group L: workflow preserves distinct candidate_bound & legacy_fixture modes
    wf_text = Path(".github/workflows/browser-qa.yml").read_text(encoding="utf-8")
    assert "candidate_bound" in wf_text
    assert "legacy_fixture" in wf_text
    assert "npm ci --ignore-scripts" in wf_text
    assert "contents: read" in wf_text
    assert "persist-credentials: false" in wf_text


def test_fix002_verify_candidate_rejection_branches_and_empty_preview(tmp_path: Path) -> None:
    storage, prep = _prepare_real_candidate(tmp_path)
    assert prep.handoff is not None and prep.qa_report is not None
    assert prep.portfolio_content is not None and prep.pdf_bytes is not None
    assert prep.docx_bytes is not None and prep.patch_plan is not None
    assert prep.change_plan is not None

    # Empty project preview rendering (covers browser_stage.py:241)
    empty_html = render_candidate_preview_html(
        PortfolioContent(), candidate_id="cand_empty", cv_download_path="public/cv/resume.pdf"
    )
    assert "No public projects published in this candidate." in empty_html

    # Unexpected production/mutation/receipt flags (lines 96, 98, 100)
    bad_flags = prep.model_copy(
        update={
            "production_publishing_enabled": True,
            "external_mutation_performed": True,
            "release_receipts_issued": True,
        }
    )
    _, flag_errs = verify_candidate_for_browser_qa(
        bad_flags, vault_storage=storage, expected_portfolio_source_revision=_PORTFOLIO_REV
    )
    for code in (
        "production_publishing_must_be_disabled",
        "unexpected_external_mutation",
        "unexpected_release_receipts",
    ):
        assert code in flag_errs

    # Schema-invalid core QA report (lines 124-125)
    tamp_qa = prep.qa_report.model_copy(update={"report_digest": _sha(b"tampered")})
    _, inv_errs = verify_candidate_for_browser_qa(
        prep.model_copy(update={"qa_report": tamp_qa}),
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
    )
    assert inv_errs == ["core_qa_report_invalid"]

    # Non-synthetic classification, premature release_ready, failed core QA, browser not NOT_RUN
    core_qa = prep.qa_report
    ns_gates = [
        QAGateResult(
            gate_id=g.gate_id,
            status=(
                QAGateStatus.FAIL
                if g.gate_id == "qa_privacy_secret_scan"
                else (QAGateStatus.PASS if g.gate_id in REQUIRED_BROWSER_GATE_IDS else g.status)
            ),
        )
        for g in core_qa.gates
    ]
    ns_dig = compute_qa_report_digest(
        schema_version=core_qa.schema_version,
        status=QAStatus.FAILED,
        core_qa_passed=False,
        release_ready=False,
        evidence_classification="production",
        bindings=core_qa.bindings,
        gates=ns_gates,
    )
    ns_qa = core_qa.model_copy(
        update={
            "status": QAStatus.FAILED,
            "core_qa_passed": False,
            "evidence_classification": "production",
            "gates": ns_gates,
            "report_digest": ns_dig,
        }
    )
    _, ns_errs = verify_candidate_for_browser_qa(
        prep.model_copy(
            update={
                "qa_report": ns_qa,
                "handoff": prep.handoff.model_copy(
                    update={"release_ready": True, "core_qa_passed": False}
                ),
            }
        ),
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
    )
    for code in (
        "non_synthetic_candidate_not_supported",
        "core_qa_must_not_be_release_ready",
        "core_qa_not_passed",
        "core_gate_not_passing:qa_privacy_secret_scan",
        "browser_gate_not_pending:qa_playwright_visual",
    ):
        assert code in ns_errs

    # All handoff/binding digest mismatch guards
    # (lines 151, 153, 163, 165, 169, 177, 183, 188, 194, 196)
    bad_sha = _sha(b"mismatch")
    bad_handoff = prep.handoff.model_copy(
        update={
            "vault_revision": "999",
            "snapshot_digest": bad_sha,
            "portfolio_content_digest": bad_sha,
            "portfolio_content_bytes_digest": bad_sha,
            "cv_docx_digest": bad_sha,
            "cv_projection_digest": bad_sha,
            "template_digest": bad_sha,
            "patch_plan_digest": bad_sha,
            "qa_report_digest": bad_sha,
        }
    )
    bad_pub_cv = prep.portfolio_content.public_cv
    assert bad_pub_cv is not None
    bad_content = prep.portfolio_content.model_copy(
        update={"public_cv": bad_pub_cv.model_copy(update={"sha256": bad_sha})}
    )
    bad_bindings = core_qa.bindings.model_copy(
        update={
            "public_cv_pdf_digest": bad_sha,
            "artifact_digests": {"pdf": bad_sha, "docx": bad_sha},
        }
    )
    bad_b_dig = compute_qa_report_digest(
        schema_version=core_qa.schema_version,
        status=core_qa.status,
        core_qa_passed=core_qa.core_qa_passed,
        release_ready=core_qa.release_ready,
        evidence_classification=core_qa.evidence_classification,
        bindings=bad_bindings,
        gates=core_qa.gates,
    )
    bad_b_qa = core_qa.model_copy(update={"bindings": bad_bindings, "report_digest": bad_b_dig})
    _, digest_errs = verify_candidate_for_browser_qa(
        prep.model_copy(
            update={
                "handoff": bad_handoff,
                "portfolio_content": bad_content,
                "qa_report": bad_b_qa,
            }
        ),
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
    )
    for code in (
        "vault_revision_mismatch",
        "snapshot_digest_mismatch",
        "portfolio_content_digest_mismatch",
        "portfolio_content_bytes_digest_mismatch",
        "cv_docx_digest_mismatch",
        "public_cv_provenance_mismatch",
        "qa_public_cv_pdf_digest_mismatch",
        "qa_pdf_artifact_digest_mismatch",
        "qa_docx_artifact_digest_mismatch",
        "cv_projection_digest_mismatch",
        "template_digest_mismatch",
        "patch_or_change_plan_digest_mismatch",
        "core_qa_report_digest_mismatch",
    ):
        assert code in digest_errs

    # Blocked candidate finalization (line 411)
    blk_fin = finalize_candidate_browser_qa(
        AuthoritativeCandidatePreparationResult(run_id="run_blk_fin", status="blocked"),
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
        browser_report={},
        expected_html_digest=bad_sha,
        expected_content_bytes_digest=bad_sha,
        evaluation_time=_T0,
    )
    assert blk_fin.status == "blocked"
    assert blk_fin.blockers == ("candidate_not_ready_for_browser_qa",)


def test_fix003_and_fix004_forged_digests_and_screenshot_safety(tmp_path: Path) -> None:
    storage, prep = _prepare_real_candidate(tmp_path)
    assert prep.portfolio_content is not None and prep.pdf_bytes is not None
    assert prep.portfolio_content.public_cv is not None
    cid, errs = verify_candidate_for_browser_qa(
        prep, vault_storage=storage, expected_portfolio_source_revision=_PORTFOLIO_REV
    )
    assert not errs and cid is not None

    # FIX-003: coordinated forgery of BOTH expected_* and observed_* digests must fail
    forged_html = _sha(b"forged-html")
    forged_cnt = _sha(b"forged-content")
    exp_forged = {
        "html_digest": forged_html,
        "content_bytes_digest": forged_cnt,
        "pdf_digest": _sha(prep.pdf_bytes),
    }
    shot_dir = tmp_path / "shots_fix003"
    forged_rep = _valid_browser_report(candidate_id=cid, exp=exp_forged, shot_dir=shot_dir)
    forged_rep["fixture_id"] = "wrong_fixture_id"
    res_forged = finalize_candidate_browser_qa(
        prep,
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
        browser_report=forged_rep,
        expected_html_digest=forged_html,
        expected_content_bytes_digest=forged_cnt,
        evaluation_time=_T0,
        screenshot_dir=shot_dir,
    )
    assert res_forged.status == "blocked"
    for code in (
        "browser_expected_html_digest_mismatch",
        "browser_expected_content_digest_mismatch",
        "browser_observed_html_digest_mismatch",
        "browser_observed_content_digest_mismatch",
        "browser_report_fixture_mismatch",
    ):
        assert code in res_forged.blockers

    # FIX-004: screenshot_dir=None rejected
    real_exp = {
        "html_digest": _sha(
            render_candidate_preview_html(
                prep.portfolio_content,
                candidate_id=cid,
                cv_download_path=prep.portfolio_content.public_cv.download_path,
            ).encode("utf-8")
        ),
        "content_bytes_digest": _sha(prep.portfolio_content.canonical_json().encode("utf-8")),
        "pdf_digest": _sha(prep.pdf_bytes),
    }
    res_nodir = finalize_candidate_browser_qa(
        prep,
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
        browser_report=_valid_browser_report(candidate_id=cid, exp=real_exp),
        expected_html_digest=real_exp["html_digest"],
        expected_content_bytes_digest=real_exp["content_bytes_digest"],
        evaluation_time=_T0,
        screenshot_dir=None,
    )
    assert res_nodir.status == "blocked"
    assert "screenshot_dir_required" in res_nodir.blockers

    # FIX-004: malformed viewports list rejected
    rep_bad_vps = _valid_browser_report(candidate_id=cid, exp=real_exp)
    rep_bad_vps["viewports"] = "not-a-list"
    res_bad_vps = finalize_candidate_browser_qa(
        prep,
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
        browser_report=rep_bad_vps,
        expected_html_digest=real_exp["html_digest"],
        expected_content_bytes_digest=real_exp["content_bytes_digest"],
        evaluation_time=_T0,
        screenshot_dir=shot_dir,
    )
    assert res_bad_vps.status == "blocked"
    assert "screenshot_viewports_malformed" in res_bad_vps.blockers

    # FIX-004: invalid traversal name, duplicate name, and malformed entry rejected
    rep_unsafe = _valid_browser_report(candidate_id=cid, exp=real_exp)
    rep_unsafe["viewports"] = [
        "bad-entry",
        {"name": "../escape", "screenshot_sha256": forged_html},
        {"name": "desktop", "screenshot_sha256": forged_html},
        {"name": "desktop", "screenshot_sha256": forged_html},
    ]
    res_unsafe = finalize_candidate_browser_qa(
        prep,
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
        browser_report=rep_unsafe,
        expected_html_digest=real_exp["html_digest"],
        expected_content_bytes_digest=real_exp["content_bytes_digest"],
        evaluation_time=_T0,
        screenshot_dir=shot_dir,
    )
    assert res_unsafe.status == "blocked"
    for code in (
        "screenshot_viewport_entry_malformed",
        "screenshot_viewport_name_invalid",
        "screenshot_viewport_duplicate:desktop",
        "screenshot_viewport_matrix_incomplete",
    ):
        assert code in res_unsafe.blockers

    # FIX-004: symlink rejected before reading
    outside = tmp_path / "outside.png"
    outside.write_bytes(b"\x89PNG\r\n\x1a\noutside")
    sym_dir = tmp_path / "shots_sym"
    sym_dir.mkdir()
    sym_target = sym_dir / "desktop.png"
    sym_target.symlink_to(outside)
    res_sym = finalize_candidate_browser_qa(
        prep,
        vault_storage=storage,
        expected_portfolio_source_revision=_PORTFOLIO_REV,
        browser_report=_valid_browser_report(candidate_id=cid, exp=real_exp),
        expected_html_digest=real_exp["html_digest"],
        expected_content_bytes_digest=real_exp["content_bytes_digest"],
        evaluation_time=_T0,
        screenshot_dir=sym_dir,
    )
    assert res_sym.status == "blocked"
    assert "screenshot_path_unsafe:desktop" in res_sym.blockers
