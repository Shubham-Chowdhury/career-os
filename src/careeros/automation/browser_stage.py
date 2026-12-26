"""Candidate-bound hosted browser QA verification & complete synthetic QA report (`016-D1`).

Connects `AuthoritativeCandidatePreparationResult` to a loopback-only synthetic preview
server, binds actual Playwright-observed HTML/JSON/PDF byte digests, verifies screenshots
and negative controls, and emits a NEW complete synthetic `QAReport` without mutating the
original core report (`release_ready=False`). Never deploys, publishes, or issues receipts.
"""

from __future__ import annotations

import hashlib
import html
import http.server
import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import StrictBool, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.automation.candidate import AuthoritativeCandidatePreparationResult
from careeros.cv.eligibility import is_safe_https_url
from careeros.knowledge.entities import Sha256Digest
from careeros.models.common import StrictBaseModel
from careeros.portfolio.models import PortfolioContent
from careeros.qa.browser import (
    VIEWPORT_MATRIX,
    BrowserGateEvidence,
    BrowserQABinding,
    build_browser_evidence_from_report,
    render_synthetic_portfolio_html,
)
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QAGateStatus,
    QAReport,
    QAStatus,
    compute_qa_report_digest,
)
from careeros.vault.store import VaultStorage

_CANDIDATE_FIXTURE_ID = "cand_preview_v1"
_ALLOWLISTED_CONTENT_URL = "/data/content.json"
_PRIVATE_PROBE_PATHS: frozenset[str] = frozenset(
    {"/cv/private.pdf", "/cv/resume.docx", "/vault/state.json", "/../secrets.json"}
)


def _sha256_bytes(raw: bytes) -> Sha256Digest:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class CandidateBrowserStageResult(StrictBaseModel):
    """Sanitized outcome of candidate-bound browser QA and final synthetic QA report assembly."""

    status: Literal["synthetic_qa_complete", "blocked"]
    candidate_id: StrictStr | None = None
    fixture_id: StrictStr | None = None
    html_digest: Sha256Digest | None = None
    observed_content_digest: Sha256Digest | None = None
    observed_html_digest: Sha256Digest | None = None
    observed_cv_digest: Sha256Digest | None = None
    browser_evidence: BrowserGateEvidence | None = None
    final_qa_report: QAReport | None = None
    original_core_qa_release_ready: StrictBool = False
    production_publishing_enabled: StrictBool = False
    external_mutation_performed: StrictBool = False
    release_receipts_issued: StrictBool = False
    blockers: tuple[StrictStr, ...] = ()


def _blocked(blockers: list[str] | tuple[str, ...]) -> CandidateBrowserStageResult:
    return CandidateBrowserStageResult(
        status="blocked",
        blockers=tuple(sorted(set(blockers))),
        original_core_qa_release_ready=False,
        production_publishing_enabled=False,
        external_mutation_performed=False,
        release_receipts_issued=False,
    )


def verify_candidate_for_browser_qa(
    prep_result: AuthoritativeCandidatePreparationResult,
    *,
    vault_storage: VaultStorage,
    expected_portfolio_source_revision: str,
) -> tuple[str | None, list[str]]:
    """Independently verify candidate handoff, persisted vault state, and actual bytes."""
    errors: list[str] = []
    if prep_result.status != "ready_for_browser_qa":
        return None, ["candidate_not_ready_for_browser_qa"]
    if prep_result.production_publishing_enabled:
        errors.append("production_publishing_must_be_disabled")
    if prep_result.external_mutation_performed:
        errors.append("unexpected_external_mutation")
    if prep_result.release_receipts_issued:
        errors.append("unexpected_release_receipts")

    handoff = prep_result.handoff
    raw_qa = prep_result.qa_report
    pdf_bytes = prep_result.pdf_bytes
    docx_bytes = prep_result.docx_bytes
    content = prep_result.portfolio_content
    patch_plan = prep_result.patch_plan
    change_plan = prep_result.change_plan
    render_res = prep_result.cv_render_result
    if (
        handoff is None
        or raw_qa is None
        or not pdf_bytes
        or not docx_bytes
        or content is None
        or patch_plan is None
        or change_plan is None
        or render_res is None
    ):
        return None, ["candidate_artifacts_or_metadata_missing"]

    try:
        qa_report = QAReport.model_validate(raw_qa.model_dump(mode="python", warnings="error"))
    except (ValidationError, PydanticSerializationError):
        return None, ["core_qa_report_invalid"]

    if qa_report.evidence_classification != "synthetic":
        errors.append("non_synthetic_candidate_not_supported")
    if qa_report.release_ready or handoff.release_ready:
        errors.append("core_qa_must_not_be_release_ready")
    if not qa_report.core_qa_passed or not handoff.core_qa_passed:
        errors.append("core_qa_not_passed")

    gate_map = {g.gate_id: g for g in qa_report.gates}
    for gid in REQUIRED_CORE_GATE_IDS:
        if gid not in gate_map or gate_map[gid].status != QAGateStatus.PASS:
            errors.append(f"core_gate_not_passing:{gid}")
    for gid in REQUIRED_BROWSER_GATE_IDS:
        if gid not in gate_map or gate_map[gid].status != QAGateStatus.NOT_RUN:
            errors.append(f"browser_gate_not_pending:{gid}")

    bundle, rev_handle = vault_storage.load_bundle()
    actual_snap_digest = bundle.knowledge.compute_digest()
    actual_content_digest = content.compute_digest()
    actual_content_bytes_digest = _sha256_bytes(content.canonical_json().encode("utf-8"))
    actual_pdf_digest = _sha256_bytes(pdf_bytes)
    actual_docx_digest = _sha256_bytes(docx_bytes)
    b = qa_report.bindings

    if handoff.vault_revision != rev_handle.revision_id:
        errors.append("vault_revision_mismatch")
    if handoff.snapshot_digest != actual_snap_digest or b.snapshot_digest != actual_snap_digest:
        errors.append("snapshot_digest_mismatch")
    if (
        handoff.portfolio_source_revision != expected_portfolio_source_revision
        or b.source_revision != expected_portfolio_source_revision
    ):
        errors.append("portfolio_source_revision_mismatch")
    if (
        handoff.portfolio_content_digest != actual_content_digest
        or b.portfolio_content_digest != actual_content_digest
    ):
        errors.append("portfolio_content_digest_mismatch")
    if handoff.portfolio_content_bytes_digest != actual_content_bytes_digest:
        errors.append("portfolio_content_bytes_digest_mismatch")
    if handoff.cv_pdf_digest != actual_pdf_digest:
        errors.append("cv_pdf_digest_mismatch")
    if handoff.cv_docx_digest != actual_docx_digest:
        errors.append("cv_docx_digest_mismatch")
    if content.public_cv is None or content.public_cv.sha256 != actual_pdf_digest:
        errors.append("public_cv_provenance_mismatch")
    if b.public_cv_pdf_digest != actual_pdf_digest:
        errors.append("qa_public_cv_pdf_digest_mismatch")
    if b.artifact_digests.get("pdf") != actual_pdf_digest:
        errors.append("qa_pdf_artifact_digest_mismatch")
    if b.artifact_digests.get("docx") != actual_docx_digest:
        errors.append("qa_docx_artifact_digest_mismatch")
    if (
        b.cv_semantic_digest != handoff.cv_semantic_digest
        or b.cv_renderer_safe_digest != handoff.cv_renderer_safe_digest
        or b.cv_projection_digest != handoff.cv_projection_digest
    ):
        errors.append("cv_projection_digest_mismatch")
    if (
        b.template_digest != handoff.template_digest
        or b.template_config_digest != handoff.template_config_digest
    ):
        errors.append("template_digest_mismatch")
    if (
        handoff.patch_plan_digest != patch_plan.plan_digest
        or handoff.change_plan_digest != change_plan.plan_digest
        or b.patch_digest != handoff.patch_plan_digest
    ):
        errors.append("patch_or_change_plan_digest_mismatch")
    if handoff.qa_report_digest != qa_report.report_digest:
        errors.append("core_qa_report_digest_mismatch")

    if errors:
        return None, sorted(set(errors))

    canonical_key = json.dumps(
        {
            "vault_revision": handoff.vault_revision,
            "snapshot_digest": handoff.snapshot_digest,
            "portfolio_source_revision": handoff.portfolio_source_revision,
            "portfolio_content_digest": handoff.portfolio_content_digest,
            "cv_pdf_digest": handoff.cv_pdf_digest,
            "qa_report_digest": handoff.qa_report_digest,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"cand_{hashlib.sha256(canonical_key).hexdigest()[:16]}", []


def render_candidate_preview_html(
    content: PortfolioContent,
    *,
    candidate_id: str,
    cv_download_path: str,
) -> str:
    """Render actual verified PortfolioContent into an escaped synthetic preview page."""
    cv_href = "/" + cv_download_path.lstrip("/")
    esc_cid = html.escape(candidate_id, quote=True)
    esc_cv_href = html.escape(cv_href, quote=True)

    proj_items: list[str] = []
    for proj in content.projects:
        link_html = ""
        if proj.github_url and is_safe_https_url(proj.github_url):
            esc_url = html.escape(proj.github_url, quote=True)
            link_html = f"<a href='{esc_url}'>Repository</a>"
        proj_items.append(
            "<article>"
            f"<h3>{html.escape(proj.title, quote=True)}</h3>"
            f"<p>{html.escape(proj.summary, quote=True)}</p>"
            f"{link_html}"
            "</article>"
        )
    if not proj_items:
        proj_items.append("<p>No public projects published in this candidate.</p>")

    cert_items: list[str] = []
    for cert in content.certifications:
        cert_items.append(
            f"<li>{html.escape(cert.title, quote=True)} — "
            f"{html.escape(cert.issuer, quote=True)} "
            f"({html.escape(cert.status, quote=True)})</li>"
        )
    cert_html = f"<ul>{''.join(cert_items)}</ul>" if cert_items else "<p>No certifications.</p>"

    skill_items = "".join(f"<li>{html.escape(sk.name, quote=True)}</li>" for sk in content.skills)
    skill_html = (
        f"<section id='skills'><h2>Skills</h2><ul>{skill_items}</ul></section>"
        if skill_items
        else ""
    )

    ach_items = "".join(
        f"<li>{html.escape(a.title, quote=True)} ({a.year})</li>" for a in content.achievements
    )
    ach_html = (
        f"<section id='achievements'><h2>Achievements</h2><ul>{ach_items}</ul></section>"
        if ach_items
        else ""
    )

    edu_items = "".join(
        f"<li>{html.escape(e.program, quote=True)} — {html.escape(e.institution, quote=True)}</li>"
        for e in content.educations
    )
    edu_html = (
        f"<section id='education'><h2>Education</h2><ul>{edu_items}</ul></section>"
        if edu_items
        else ""
    )

    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>CareerOS Candidate Preview ({esc_cid})</title>"
        "<style>"
        "*{box-sizing:border-box}body{margin:0;font-family:sans-serif;line-height:1.5;"
        "color:#111;background:#fff;max-width:100%;overflow-x:hidden}"
        "header,main,footer{max-width:960px;margin:0 auto;padding:16px}"
        "nav a,main a{display:inline-block;min-width:44px;min-height:44px;padding:10px 12px;"
        "color:#0044aa;text-decoration:underline}"
        "a:focus-visible{outline:3px solid #0044aa;outline-offset:2px}"
        "img{max-width:100%;height:auto}"
        "</style></head>"
        f"<body data-candidate-id='{esc_cid}'>"
        "<header><nav aria-label='Primary'>"
        "<a href='#projects'>Projects</a>"
        "<a href='#certifications'>Certifications</a>"
        f"<a href='{esc_cv_href}'>Download CV</a>"
        "</nav></header>"
        "<main>"
        "<h1>Synthetic Candidate Portfolio Preview</h1>"
        f"<section id='projects'><h2>Projects</h2>{''.join(proj_items)}</section>"
        f"<section id='certifications'><h2>Certifications</h2>{cert_html}</section>"
        f"{skill_html}{ach_html}{edu_html}"
        "</main>"
        "<footer><p>Synthetic candidate preview surface only.</p></footer>"
        "</body></html>"
    )


def start_candidate_browser_fixture_server(
    *,
    content: PortfolioContent,
    pdf_bytes: bytes,
    candidate_id: str,
    cv_download_path: str,
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, str, dict[str, str]]:
    """Start loopback-only preview server serving exact candidate HTML, JSON, and PDF bytes."""
    cv_url_path = "/" + cv_download_path.lstrip("/")
    html_bytes = render_candidate_preview_html(
        content, candidate_id=candidate_id, cv_download_path=cv_download_path
    ).encode("utf-8")
    content_bytes = content.canonical_json().encode("utf-8")
    expected_digests: dict[str, str] = {
        "html_digest": _sha256_bytes(html_bytes),
        "content_bytes_digest": _sha256_bytes(content_bytes),
        "pdf_digest": _sha256_bytes(pdf_bytes),
        "cv_url_path": cv_url_path,
        "content_url_path": _ALLOWLISTED_CONTENT_URL,
    }

    class _CandidateHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return
            if self.path == _ALLOWLISTED_CONTENT_URL:
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(content_bytes)))
                self.end_headers()
                self.wfile.write(content_bytes)
                return
            if self.path == cv_url_path:
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Length", str(len(pdf_bytes)))
                self.end_headers()
                self.wfile.write(pdf_bytes)
                return
            if self.path == "/negative/bad-cv":
                body = b"not a pdf"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path in _PRIVATE_PROBE_PATHS:
                self.send_response(404)
                self.end_headers()
                return
            variant_map = {
                "/negative/overflow": "overflow",
                "/negative/broken-link": "broken_link",
                "/negative/missing-image": "missing_image",
                "/negative/a11y": "a11y",
                "/negative/unsafe-link": "unsafe_link",
            }
            variant = variant_map.get(self.path)
            if variant is None:
                self.send_response(404)
                self.end_headers()
                return
            neg_html = render_synthetic_portfolio_html(variant=variant).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(neg_html)))
            self.end_headers()
            self.wfile.write(neg_html)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CandidateHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{port}", expected_digests


def finalize_candidate_browser_qa(
    prep_result: AuthoritativeCandidatePreparationResult,
    *,
    vault_storage: VaultStorage,
    expected_portfolio_source_revision: str,
    browser_report: dict[str, object],
    expected_html_digest: str,
    expected_content_bytes_digest: str,
    evaluation_time: datetime,
    screenshot_dir: Path | None = None,
) -> CandidateBrowserStageResult:
    """Verify candidate-bound Playwright output and assemble a NEW complete synthetic QAReport."""
    candidate_id, cand_errors = verify_candidate_for_browser_qa(
        prep_result,
        vault_storage=vault_storage,
        expected_portfolio_source_revision=expected_portfolio_source_revision,
    )
    if cand_errors or candidate_id is None:
        return _blocked(cand_errors)

    assert (
        prep_result.handoff is not None
        and prep_result.qa_report is not None
        and prep_result.portfolio_content is not None
        and prep_result.portfolio_content.public_cv is not None
    )
    handoff = prep_result.handoff
    core_qa = prep_result.qa_report
    content = prep_result.portfolio_content
    public_cv = content.public_cv
    assert public_cv is not None
    errors: list[str] = []

    # FIX-003: Independently reconstruct canonical HTML & portfolio JSON digests.
    # Caller-provided expected_* digests act only as additional equality constraints.
    canonical_html_digest = _sha256_bytes(
        render_candidate_preview_html(
            content,
            candidate_id=candidate_id,
            cv_download_path=public_cv.download_path,
        ).encode("utf-8")
    )
    canonical_content_bytes_digest = _sha256_bytes(content.canonical_json().encode("utf-8"))
    if expected_html_digest != canonical_html_digest:
        errors.append("browser_expected_html_digest_mismatch")
    if expected_content_bytes_digest != canonical_content_bytes_digest:
        errors.append("browser_expected_content_digest_mismatch")

    raw_cid = str(browser_report.get("candidate_id", ""))
    if raw_cid != candidate_id:
        errors.append("browser_report_candidate_id_mismatch")
    if str(browser_report.get("fixture_id", "")) != _CANDIDATE_FIXTURE_ID:
        errors.append("browser_report_fixture_mismatch")
    obs_html = str(browser_report.get("observed_html_digest", ""))
    obs_cnt = str(browser_report.get("observed_content_digest", ""))
    obs_cv = str(browser_report.get("observed_cv_digest", ""))
    if obs_html != canonical_html_digest:
        errors.append("browser_observed_html_digest_mismatch")
    if obs_cnt != canonical_content_bytes_digest:
        errors.append("browser_observed_content_digest_mismatch")
    if obs_cv != handoff.cv_pdf_digest:
        errors.append("browser_observed_cv_digest_mismatch")
    if browser_report.get("cv_link_present") is not True:
        errors.append("browser_cv_link_missing")

    # FIX-004: Require screenshot_dir & strictly validate viewport names and resolved paths.
    allowed_vp_names = frozenset(name for name, _, _ in VIEWPORT_MATRIX)
    if screenshot_dir is None:
        errors.append("screenshot_dir_required")
    else:
        raw_vps = browser_report.get("viewports")
        if not isinstance(raw_vps, list):
            errors.append("screenshot_viewports_malformed")
        else:
            root_resolved = screenshot_dir.resolve()
            seen_vps: set[str] = set()
            for vp in raw_vps:
                if not isinstance(vp, dict):
                    errors.append("screenshot_viewport_entry_malformed")
                    continue
                vp_name_raw = vp.get("name")
                if not isinstance(vp_name_raw, str) or vp_name_raw not in allowed_vp_names:
                    errors.append("screenshot_viewport_name_invalid")
                    continue
                if vp_name_raw in seen_vps:
                    errors.append(f"screenshot_viewport_duplicate:{vp_name_raw}")
                    continue
                seen_vps.add(vp_name_raw)
                shot_sha = str(vp.get("screenshot_sha256", ""))
                shot_path = screenshot_dir / f"{vp_name_raw}.png"
                if shot_path.is_symlink():
                    errors.append(f"screenshot_path_unsafe:{vp_name_raw}")
                    continue
                try:
                    resolved_shot = shot_path.resolve()
                    resolved_shot.relative_to(root_resolved)
                except (OSError, ValueError):
                    errors.append(f"screenshot_path_unsafe:{vp_name_raw}")
                    continue
                if not resolved_shot.is_file():
                    errors.append(f"screenshot_file_missing:{vp_name_raw}")
                    continue
                try:
                    shot_bytes = resolved_shot.read_bytes()
                except OSError:
                    errors.append(f"screenshot_read_error:{vp_name_raw}")
                    continue
                if _sha256_bytes(shot_bytes) != shot_sha:
                    errors.append(f"screenshot_file_tampered:{vp_name_raw}")
            if seen_vps != allowed_vp_names:
                errors.append("screenshot_viewport_matrix_incomplete")

    binding = BrowserQABinding(
        candidate_id=candidate_id,
        source_revision=handoff.portfolio_source_revision,
        content_digest=handoff.portfolio_content_digest,
        artifact_digest=handoff.cv_pdf_digest,
        fixture_id=_CANDIDATE_FIXTURE_ID,
        browser_version=str(browser_report.get("browser_version", "")),
        evaluated_at=evaluation_time,
        evidence_classification="synthetic",
    )
    evidence, browser_gates, browser_errors = build_browser_evidence_from_report(
        browser_report,
        binding=binding,
        expected_cv_sha256=handoff.cv_pdf_digest,
        evaluation_time=evaluation_time,
        allow_synthetic=True,
    )
    errors.extend(browser_errors)
    if errors or evidence is None:
        return _blocked(errors)

    enriched_browser_gates = [
        g.model_copy(
            update={
                "details": {
                    **g.details,
                    "candidate_id": candidate_id,
                    "browser_result_digest": evidence.result_digest,
                    "observed_html_digest": obs_html,
                    "observed_content_digest": obs_cnt,
                    "observed_cv_digest": obs_cv,
                }
            }
        )
        for g in browser_gates
    ]
    core_only = [g for g in core_qa.gates if g.gate_id in REQUIRED_CORE_GATE_IDS]
    all_gates = sorted([*core_only, *enriched_browser_gates], key=lambda g: g.gate_id)
    final_digest = compute_qa_report_digest(
        schema_version=core_qa.schema_version,
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=core_qa.bindings,
        gates=all_gates,
    )
    final_report = QAReport(
        schema_version=core_qa.schema_version,
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=core_qa.bindings,
        gates=all_gates,
        report_digest=final_digest,
        evaluated_at=evaluation_time,
    )
    return CandidateBrowserStageResult(
        status="synthetic_qa_complete",
        candidate_id=candidate_id,
        fixture_id=_CANDIDATE_FIXTURE_ID,
        html_digest=canonical_html_digest,
        observed_content_digest=obs_cnt,
        observed_html_digest=obs_html,
        observed_cv_digest=obs_cv,
        browser_evidence=evidence,
        final_qa_report=final_report,
        original_core_qa_release_ready=core_qa.release_ready,
        production_publishing_enabled=False,
        external_mutation_performed=False,
        release_receipts_issued=False,
    )
