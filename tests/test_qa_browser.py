"""Unit, URL-policy, fixture-server, and evidence-binding tests for browser QA (`T-701` Part 2)."""

from __future__ import annotations

import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any

from careeros.qa.browser import (
    REQUIRED_NEGATIVE_CONTROLS,
    SYNTHETIC_PDF_SHA256,
    VIEWPORT_MATRIX,
    BrowserA11yResult,
    BrowserGateEvidence,
    BrowserLinkResult,
    BrowserQABinding,
    BrowserViewportResult,
    build_browser_evidence_from_report,
    build_browser_gate_results,
    compute_browser_result_digest,
    render_synthetic_portfolio_html,
    start_synthetic_browser_fixture_server,
    validate_browser_url_policy,
    verify_browser_evidence,
)
from careeros.qa.models import QAGateStatus

_TS = datetime(2026, 12, 22, 0, 0, tzinfo=UTC)
_SHA_A = f"sha256:{'a' * 64}"
_SHA_B = f"sha256:{'b' * 64}"


def _make_binding(
    *,
    browser_version: str = "chromium-140.0.0",
    classification: str = "synthetic",
) -> BrowserQABinding:
    return BrowserQABinding(
        candidate_id="cand_bqa001",
        source_revision="rev_bqa001",
        content_digest=_SHA_A,
        artifact_digest=_SHA_B,
        fixture_id="synth_portfolio_v1",
        browser_version=browser_version,
        evaluated_at=_TS,
        evidence_classification=classification,  # type: ignore[arg-type]
    )


def _full_viewports(*, screenshot_sha256: str | None = _SHA_A) -> list[BrowserViewportResult]:
    return [
        BrowserViewportResult(
            name="desktop", width=1440, height=900, screenshot_sha256=screenshot_sha256
        ),
        BrowserViewportResult(
            name="tablet", width=768, height=1024, screenshot_sha256=screenshot_sha256
        ),
        BrowserViewportResult(
            name="mobile", width=375, height=812, screenshot_sha256=screenshot_sha256
        ),
    ]


def _make_evidence(
    *,
    binding: BrowserQABinding | None = None,
    viewports: list[BrowserViewportResult] | None = None,
    a11y: BrowserA11yResult | None = None,
    links: BrowserLinkResult | None = None,
    visual_status: QAGateStatus = QAGateStatus.PASS,
    a11y_status: QAGateStatus = QAGateStatus.PASS,
    links_status: QAGateStatus = QAGateStatus.PASS,
) -> BrowserGateEvidence:
    bnd = binding or _make_binding()
    vps = viewports if viewports is not None else _full_viewports()
    a = a11y or BrowserA11yResult()
    lk = links or BrowserLinkResult(
        cv_download_ok=True, cv_mime_type="application/pdf", cv_sha256=SYNTHETIC_PDF_SHA256
    )
    dig = compute_browser_result_digest(
        binding=bnd,
        viewports=vps,
        a11y=a,
        links=lk,
        visual_status=visual_status,
        a11y_status=a11y_status,
        links_status=links_status,
    )
    return BrowserGateEvidence(
        binding=bnd,
        viewports=vps,
        a11y=a,
        links=lk,
        visual_status=visual_status,
        a11y_status=a11y_status,
        links_status=links_status,
        result_digest=dig,
    )


def _make_valid_report(*, browser_version: str = "chromium-140.0.0") -> dict[str, Any]:
    return {
        "browser_version": browser_version,
        "fixture_id": "synth_portfolio_v1",
        "viewports": [v.model_dump(mode="json") for v in _full_viewports()],
        "a11y": BrowserA11yResult().model_dump(mode="json"),
        "links": BrowserLinkResult(
            cv_download_ok=True,
            cv_mime_type="application/pdf",
            cv_sha256=SYNTHETIC_PDF_SHA256,
        ).model_dump(mode="json"),
        "negative_checks": {k: True for k in REQUIRED_NEGATIVE_CONTROLS},
    }


def test_browser_evidence_positive_and_negative_controls() -> None:
    assert len(VIEWPORT_MATRIX) == 3
    bnd = _make_binding()
    ev = _make_evidence(binding=bnd)

    ok_syn, errs_syn = verify_browser_evidence(
        ev,
        expected_binding=bnd,
        evaluation_time=_TS + timedelta(hours=1),
        allow_synthetic=True,
        expected_cv_sha256=SYNTHETIC_PDF_SHA256,
        require_real_browser_version=True,
    )
    assert ok_syn and errs_syn == []

    # Missing evidence fails closed
    assert verify_browser_evidence(None, expected_binding=bnd, evaluation_time=_TS) == (
        False,
        ["browser_evidence_missing"],
    )

    # Synthetic rejected for production
    ok_prod, errs_prod = verify_browser_evidence(
        ev,
        expected_binding=bnd,
        evaluation_time=_TS + timedelta(hours=1),
        allow_synthetic=False,
    )
    assert not ok_prod and "synthetic_browser_evidence_not_production_authorized" in errs_prod

    # Stale and future-dated evidence rejected
    _, errs_stale = verify_browser_evidence(
        ev,
        expected_binding=bnd,
        evaluation_time=_TS + timedelta(hours=48),
        allow_synthetic=True,
    )
    assert "browser_evidence_stale" in errs_stale

    _, errs_fut = verify_browser_evidence(
        ev,
        expected_binding=bnd,
        evaluation_time=_TS - timedelta(hours=1),
        allow_synthetic=True,
    )
    assert "browser_evidence_in_future" in errs_fut

    # Tampered digest & cross-candidate/revision/content/artifact/fixture/version mismatches
    tampered = ev.model_copy(update={"result_digest": _SHA_B})
    wrong_bnd = BrowserQABinding(
        candidate_id="cand_other",
        source_revision="rev_other",
        content_digest=_SHA_B,
        artifact_digest=_SHA_A,
        fixture_id="other_fixture",
        browser_version="chromium-other",
        evaluated_at=_TS,
    )
    _, errs_mis = verify_browser_evidence(
        tampered,
        expected_binding=wrong_bnd,
        evaluation_time=_TS,
        allow_synthetic=True,
        expected_cv_sha256=_SHA_A,
    )
    for code in (
        "browser_result_digest_mismatch",
        "browser_candidate_id_mismatch",
        "browser_source_revision_mismatch",
        "browser_content_digest_mismatch",
        "browser_artifact_digest_mismatch",
        "browser_fixture_id_mismatch",
        "browser_version_mismatch",
        "browser_cv_digest_mismatch",
    ):
        assert code in errs_mis

    # Placeholder browser version rejected when required
    ph_bnd = _make_binding(browser_version="chromium-playwright")
    ph_ev = _make_evidence(binding=ph_bnd)
    _, errs_ph = verify_browser_evidence(
        ph_ev,
        expected_binding=ph_bnd,
        evaluation_time=_TS,
        allow_synthetic=True,
        require_real_browser_version=True,
    )
    assert "browser_version_placeholder_rejected" in errs_ph

    # Malformed schema via model_copy fails closed
    bad_schema = ev.model_copy(update={"visual_status": "CANARY_BAD_STATUS"})
    assert verify_browser_evidence(bad_schema, expected_binding=bnd, evaluation_time=_TS) == (
        False,
        ["browser_evidence_schema_invalid"],
    )


def test_viewport_matrix_missing_measurements_and_contradictory_pass() -> None:
    bnd = _make_binding()

    # Duplicate viewport names
    dup_vps = [
        BrowserViewportResult(name="desktop", width=1440, height=900, screenshot_sha256=_SHA_A),
        BrowserViewportResult(name="desktop", width=1440, height=900, screenshot_sha256=_SHA_A),
        BrowserViewportResult(name="mobile", width=375, height=812, screenshot_sha256=_SHA_A),
    ]
    _, errs_dup = verify_browser_evidence(
        _make_evidence(viewports=dup_vps),
        expected_binding=bnd,
        evaluation_time=_TS,
        allow_synthetic=True,
    )
    assert "browser_viewport_matrix_invalid" in errs_dup

    # Wrong dimensions for tablet
    bad_dim_vps = [
        BrowserViewportResult(name="desktop", width=1440, height=900, screenshot_sha256=_SHA_A),
        BrowserViewportResult(name="tablet", width=800, height=1024, screenshot_sha256=_SHA_A),
        BrowserViewportResult(name="mobile", width=375, height=812, screenshot_sha256=_SHA_A),
    ]
    _, errs_dim = verify_browser_evidence(
        _make_evidence(viewports=bad_dim_vps),
        expected_binding=bnd,
        evaluation_time=_TS,
        allow_synthetic=True,
    )
    assert "browser_viewport_matrix_invalid" in errs_dim

    # Missing screenshot digest & missing CV digest
    no_meas = _make_evidence(
        viewports=_full_viewports(screenshot_sha256=None),
        links=BrowserLinkResult(
            cv_download_ok=True, cv_mime_type="application/pdf", cv_sha256=None
        ),
    )
    _, errs_meas = verify_browser_evidence(
        no_meas, expected_binding=bnd, evaluation_time=_TS, allow_synthetic=True
    )
    assert "browser_missing_measurement" in errs_meas

    # Contradictory PASS statuses with measured defects
    bad_vis = _make_evidence(
        viewports=[
            BrowserViewportResult(
                name="desktop",
                width=1440,
                height=900,
                horizontal_overflow=True,
                screenshot_sha256=_SHA_A,
            ),
            BrowserViewportResult(name="tablet", width=768, height=1024, screenshot_sha256=_SHA_A),
            BrowserViewportResult(name="mobile", width=375, height=812, screenshot_sha256=_SHA_A),
        ],
        visual_status=QAGateStatus.PASS,
    )
    _, errs_c1 = verify_browser_evidence(
        bad_vis, expected_binding=bnd, evaluation_time=_TS, allow_synthetic=True
    )
    assert "browser_contradictory_pass_status" in errs_c1

    # Non-passing gate rejected
    fail_a11y = _make_evidence(a11y_status=QAGateStatus.FAIL)
    _, errs_f = verify_browser_evidence(
        fail_a11y, expected_binding=bnd, evaluation_time=_TS, allow_synthetic=True
    )
    assert "browser_mandatory_gate_not_passing" in errs_f


def test_build_browser_evidence_from_report_controls() -> None:
    bnd = _make_binding()
    ev, gates, errs = build_browser_evidence_from_report(
        _make_valid_report(),
        binding=bnd,
        expected_cv_sha256=SYNTHETIC_PDF_SHA256,
        evaluation_time=_TS,
        allow_synthetic=True,
    )
    assert ev is not None and errs == []
    assert all(g.status == QAGateStatus.PASS for g in gates)

    # Synthetic rejected when allow_synthetic=False
    _, _, prod_errs = build_browser_evidence_from_report(
        _make_valid_report(),
        binding=bnd,
        expected_cv_sha256=SYNTHETIC_PDF_SHA256,
        evaluation_time=_TS,
        allow_synthetic=False,
    )
    assert "synthetic_browser_evidence_not_production_authorized" in prod_errs

    # Malformed non-dict report
    ev_none, gates_none, err_mal = build_browser_evidence_from_report(
        "not-a-dict",  # type: ignore[arg-type]
        binding=bnd,
    )
    assert ev_none is None and err_mal == ["browser_report_malformed"]
    assert all(g.status == QAGateStatus.NOT_RUN for g in gates_none)

    # Missing/failed negative controls, missing manual review flag, version/fixture mismatch
    bad_rep = _make_valid_report(browser_version="chromium-other")
    bad_rep["fixture_id"] = "other_fixture"
    bad_rep["a11y"]["manual_review_required"] = False
    bad_rep["negative_checks"]["bad_cv_detected"] = False
    _, _, bad_errs = build_browser_evidence_from_report(
        bad_rep, binding=bnd, evaluation_time=_TS, allow_synthetic=True
    )
    for code in (
        "browser_negative_control_failed:bad_cv_detected",
        "browser_manual_a11y_review_flag_missing",
        "browser_report_version_mismatch",
        "browser_report_fixture_mismatch",
    ):
        assert code in bad_errs

    # Missing negative_checks block + invalid nested schema
    invalid_rep = {"negative_checks": None, "viewports": "bad"}
    ev_bad, _, inv_errs = build_browser_evidence_from_report(invalid_rep, binding=bnd)
    assert ev_bad is None
    assert "browser_negative_controls_missing" in inv_errs
    assert "browser_report_schema_invalid" in inv_errs


def test_build_browser_gate_results_positive_and_negative() -> None:
    missing_gates = build_browser_gate_results(None)
    assert all(g.status == QAGateStatus.NOT_RUN for g in missing_gates)

    ok_gates = build_browser_gate_results(_make_evidence())
    assert all(g.status == QAGateStatus.PASS for g in ok_gates)

    bad_ev = _make_evidence(
        viewports=[
            BrowserViewportResult(
                name="mobile",
                width=375,
                height=812,
                horizontal_overflow=True,
                broken_images=1,
                clipped_primary=True,
                screenshot_sha256=_SHA_A,
            )
        ],
        a11y=BrowserA11yResult(
            violations_count=2,
            missing_landmarks=True,
            tap_target_violations=1,
        ),
        links=BrowserLinkResult(
            broken_internal_links=1,
            unsafe_url_schemes=1,
            private_document_exposed=True,
            cv_download_ok=False,
        ),
    )
    bad_gates = {g.gate_id: g for g in build_browser_gate_results(bad_ev)}
    assert bad_gates["qa_playwright_visual"].status == QAGateStatus.FAIL
    for c in ("browser_horizontal_overflow", "browser_broken_image", "browser_layout_defect"):
        assert c in bad_gates["qa_playwright_visual"].finding_codes
    assert bad_gates["qa_playwright_a11y"].status == QAGateStatus.FAIL
    for c in (
        "browser_a11y_violation",
        "browser_a11y_structure_or_focus_defect",
        "browser_mobile_tap_target_violation",
    ):
        assert c in bad_gates["qa_playwright_a11y"].finding_codes
    assert bad_gates["qa_playwright_links"].status == QAGateStatus.FAIL
    for c in (
        "browser_broken_internal_link",
        "browser_unsafe_or_unexpected_url",
        "browser_cv_download_defect",
    ):
        assert c in bad_gates["qa_playwright_links"].finding_codes


def test_browser_url_policy_controls() -> None:
    allowed = frozenset({"https://github.com"})
    assert validate_browser_url_policy("#projects") == (True, None)
    assert validate_browser_url_policy("/cv/resume.pdf") == (True, None)
    assert validate_browser_url_policy(
        "https://github.com/example/repo", allowed_origins=allowed
    ) == (True, None)
    assert validate_browser_url_policy("javascript:alert(1)") == (False, "unsafe_url_scheme")
    assert validate_browser_url_policy("https://user:pw@github.com/x") == (
        False,
        "url_credentials_forbidden",
    )
    assert validate_browser_url_policy("https://localhost/admin") == (
        False,
        "loopback_escape_forbidden",
    )
    assert validate_browser_url_policy("https://127.0.0.1/secret") == (
        False,
        "private_network_forbidden",
    )
    assert validate_browser_url_policy("https://224.0.0.1/") == (
        False,
        "private_network_forbidden",
    )
    assert validate_browser_url_policy("https://evil.example/x", allowed_origins=allowed) == (
        False,
        "unexpected_external_origin",
    )
    # Valid-format exact-origin lookalikes
    assert validate_browser_url_policy(
        "https://github.com.evil.example/repo", allowed_origins=allowed
    ) == (False, "unexpected_external_origin")
    assert validate_browser_url_policy("https://github.com:8443/repo", allowed_origins=allowed) == (
        False,
        "unexpected_external_origin",
    )
    assert validate_browser_url_policy(
        "http://127.0.0.1:41730/cv/resume.pdf",
        allow_loopback_origin="http://127.0.0.1:4173",
    ) == (False, "unsafe_url_scheme")
    assert validate_browser_url_policy("") == (False, "invalid_url")
    assert validate_browser_url_policy("https:///nohost") == (False, "missing_url_host")
    assert validate_browser_url_policy("http://[invalid") == (False, "invalid_url")
    assert validate_browser_url_policy("https://example.com:99999/") == (False, "invalid_url")
    assert validate_browser_url_policy("/\\evil.example") == (False, "unsafe_url_scheme")
    # Malformed port produces invalid_url (CI #83 FIX-001)
    assert validate_browser_url_policy(
        "http://127.0.0.1:4173.evil.example/cv/resume.pdf",
        allow_loopback_origin="http://127.0.0.1:4173",
    ) == (False, "invalid_url")
    assert validate_browser_url_policy(
        "http://127.0.0.1:4173/cv/resume.pdf",
        allow_loopback_origin="http://127.0.0.1:4173",
    ) == (True, None)


def test_synthetic_fixture_server_loopback_and_variants() -> None:
    for variant in ("valid", "overflow", "broken_link", "missing_image", "a11y", "unsafe_link"):
        assert "html" in render_synthetic_portfolio_html(variant=variant).lower()

    server, thread, url = start_synthetic_browser_fixture_server()
    try:
        with urllib.request.urlopen(f"{url}/", timeout=5) as resp:
            assert resp.status == 200
            assert "text/html" in resp.headers["Content-Type"]
            body = resp.read().decode("utf-8")
            assert "Synthetic Career Portfolio" in body

        with urllib.request.urlopen(f"{url}/cv/resume.pdf", timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers["Content-Type"] == "application/pdf"
            assert resp.read().startswith(b"%PDF-")

        with urllib.request.urlopen(f"{url}/negative/bad-cv", timeout=5) as resp:
            assert resp.headers["Content-Type"] == "text/plain"

        with urllib.request.urlopen(f"{url}/negative/overflow", timeout=5) as resp:
            assert resp.status == 200

        try:
            urllib.request.urlopen(f"{url}/does-not-exist", timeout=5)
            raise AssertionError("Expected 404 for unknown route")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
