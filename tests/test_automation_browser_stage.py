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
    QAGateStatus,
    QAStatus,
    verify_trusted_qa_report,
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

    # Group K: synthetic report remains unauthorized for production publication
    ok_prod, prod_errs = verify_trusted_qa_report(
        final,
        expected_bindings=final.bindings,
        expected_candidate_id=cid,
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
