"""Hosted Playwright browser QA contracts, URL policy, and fixture server (`T-701` Part 2)."""

from __future__ import annotations

import hashlib
import http.server
import ipaddress
import json
import threading
from datetime import datetime
from typing import Any, Final, Literal
from urllib.parse import urlparse

from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.knowledge.entities import Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.qa.models import (
    QAFinding,
    QAGateResult,
    QAGateStatus,
    QASeverity,
)

VIEWPORT_MATRIX: Final[tuple[tuple[str, int, int], ...]] = (
    ("desktop", 1440, 900),
    ("tablet", 768, 1024),
    ("mobile", 375, 812),
)
_VIEWPORT_SPEC: Final[dict[str, tuple[int, int]]] = {
    name: (width, height) for name, width, height in VIEWPORT_MATRIX
}
REQUIRED_NEGATIVE_CONTROLS: Final[frozenset[str]] = frozenset(
    {
        "overflow_detected",
        "broken_link_detected",
        "missing_image_detected",
        "a11y_defect_detected",
        "unsafe_link_detected",
        "bad_cv_detected",
    }
)
_PLACEHOLDER_BROWSER_VERSIONS: Final[frozenset[str]] = frozenset(
    {"", "chromium-playwright", "unknown"}
)

_ALLOWED_SCHEMES: Final[frozenset[str]] = frozenset({"https"})
_SYNTHETIC_PDF_BYTES: Final[bytes] = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
SYNTHETIC_PDF_SHA256: Final[Sha256Digest] = (
    f"sha256:{hashlib.sha256(_SYNTHETIC_PDF_BYTES).hexdigest()}"
)


class BrowserViewportResult(StrictBaseModel):
    """Per-viewport visual and responsive QA outcome."""

    name: Literal["desktop", "tablet", "mobile"]
    width: StrictInt = Field(ge=320, le=3840)
    height: StrictInt = Field(ge=320, le=2160)
    horizontal_overflow: StrictBool = False
    broken_images: StrictInt = Field(default=0, ge=0)
    clipped_primary: StrictBool = False
    missing_required_sections: StrictBool = False
    screenshot_sha256: Sha256Digest | None = None


class BrowserA11yResult(StrictBaseModel):
    """Automated accessibility check summary (not a substitute for manual WCAG review)."""

    violations_count: StrictInt = Field(default=0, ge=0)
    violation_ids: list[StrictStr] = Field(default_factory=list)
    missing_alt_images: StrictInt = Field(default=0, ge=0)
    missing_form_labels: StrictInt = Field(default=0, ge=0)
    missing_landmarks: StrictBool = False
    heading_skip_detected: StrictBool = False
    keyboard_focus_visible: StrictBool = True
    tap_target_violations: StrictInt = Field(default=0, ge=0)
    manual_review_required: StrictBool = True


class BrowserLinkResult(StrictBaseModel):
    """Link, navigation, external-origin, and public CV artifact check summary."""

    broken_internal_links: StrictInt = Field(default=0, ge=0)
    unsafe_url_schemes: StrictInt = Field(default=0, ge=0)
    unexpected_external_requests: StrictInt = Field(default=0, ge=0)
    private_document_exposed: StrictBool = False
    cv_download_ok: StrictBool = True
    cv_mime_type: StrictStr | None = Field(default=None, max_length=100)
    cv_sha256: Sha256Digest | None = None


class BrowserQABinding(StrictBaseModel):
    """Immutable candidate, artifact, and tooling bindings for browser QA evidence."""

    candidate_id: StrictStr = Field(min_length=3, max_length=128)
    source_revision: StrictStr = Field(min_length=1, max_length=128)
    content_digest: Sha256Digest
    artifact_digest: Sha256Digest
    fixture_id: StrictStr = Field(min_length=3, max_length=128)
    browser_version: StrictStr = Field(min_length=1, max_length=128)
    evaluated_at: UtcDatetime
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"


def compute_browser_result_digest(
    *,
    binding: BrowserQABinding,
    viewports: list[BrowserViewportResult],
    a11y: BrowserA11yResult,
    links: BrowserLinkResult,
    visual_status: QAGateStatus,
    a11y_status: QAGateStatus,
    links_status: QAGateStatus,
) -> Sha256Digest:
    """Compute canonical SHA-256 digest binding browser QA evidence to its results."""
    payload = {
        "binding": binding.model_dump(mode="json", warnings="error"),
        "viewports": [
            v.model_dump(mode="json", warnings="error")
            for v in sorted(viewports, key=lambda x: x.name)
        ],
        "a11y": a11y.model_dump(mode="json", warnings="error"),
        "links": links.model_dump(mode="json", warnings="error"),
        "visual_status": visual_status.value,
        "a11y_status": a11y_status.value,
        "links_status": links_status.value,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class BrowserGateEvidence(StrictBaseModel):
    """Structured evidence bundle emitted by hosted Playwright browser QA."""

    binding: BrowserQABinding
    viewports: list[BrowserViewportResult]
    a11y: BrowserA11yResult
    links: BrowserLinkResult
    visual_status: QAGateStatus
    a11y_status: QAGateStatus
    links_status: QAGateStatus
    result_digest: Sha256Digest


def _has_visual_defect(viewports: list[BrowserViewportResult]) -> bool:
    return any(
        v.horizontal_overflow
        or v.broken_images > 0
        or v.clipped_primary
        or v.missing_required_sections
        for v in viewports
    )


def _has_a11y_defect(a11y: BrowserA11yResult) -> bool:
    return (
        a11y.violations_count > 0
        or bool(a11y.violation_ids)
        or a11y.missing_alt_images > 0
        or a11y.missing_form_labels > 0
        or a11y.missing_landmarks
        or a11y.heading_skip_detected
        or not a11y.keyboard_focus_visible
        or a11y.tap_target_violations > 0
    )


def _has_link_defect(links: BrowserLinkResult) -> bool:
    return (
        links.broken_internal_links > 0
        or links.unsafe_url_schemes > 0
        or links.unexpected_external_requests > 0
        or links.private_document_exposed
        or not links.cv_download_ok
    )


def validate_browser_url_policy(
    raw_url: str,
    *,
    allowed_origins: frozenset[str] = frozenset(),
    allow_loopback_origin: str | None = None,
) -> tuple[bool, str | None]:
    """Validate browser URL navigation against scheme, credential, SSRF, and origin policy."""
    if not raw_url or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_url):
        return False, "invalid_url"
    if raw_url.startswith("#") or (
        raw_url.startswith("/") and not raw_url.startswith(("//", "/\\"))
    ):
        return True, None
    try:
        parsed = urlparse(raw_url)
        port = parsed.port
    except ValueError:
        return False, "invalid_url"
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        if (
            allow_loopback_origin
            and scheme == "http"
            and parsed.username is None
            and parsed.password is None
            and parsed.hostname
        ):
            host_l = parsed.hostname.lower()
            host_fmt = f"[{host_l}]" if ":" in host_l else host_l
            origin = f"http://{host_fmt}" + (f":{port}" if port else "")
            if origin == allow_loopback_origin:
                return True, None
        return False, "unsafe_url_scheme"
    if parsed.username is not None or parsed.password is not None:
        return False, "url_credentials_forbidden"
    host = parsed.hostname
    if not host:
        return False, "missing_url_host"
    host_l = host.lower()
    host_fmt = f"[{host_l}]" if ":" in host_l else host_l
    origin = f"{scheme}://{host_fmt}" + (f":{port}" if port else "")
    if allow_loopback_origin and origin == allow_loopback_origin:
        return True, None
    if host_l in {"localhost", "localhost.localdomain"} or host_l.endswith(".local"):
        return False, "loopback_escape_forbidden"
    try:
        ip = ipaddress.ip_address(host_l)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
        ):
            return False, "private_network_forbidden"
    except ValueError:
        pass
    if allowed_origins and origin not in allowed_origins:
        return False, "unexpected_external_origin"
    return True, None


def verify_browser_evidence(
    evidence: BrowserGateEvidence | None,
    *,
    expected_binding: BrowserQABinding,
    evaluation_time: datetime,
    max_age_hours: int = 24,
    allow_synthetic: bool = False,
    expected_cv_sha256: Sha256Digest | None = None,
    require_real_browser_version: bool = False,
) -> tuple[bool, list[str]]:
    """Independently verify browser QA evidence bindings, freshness, and gate outcomes."""
    if evidence is None:
        return False, ["browser_evidence_missing"]
    try:
        validated = BrowserGateEvidence.model_validate(
            evidence.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        return False, ["browser_evidence_schema_invalid"]

    errors: list[str] = []
    recomputed = compute_browser_result_digest(
        binding=validated.binding,
        viewports=validated.viewports,
        a11y=validated.a11y,
        links=validated.links,
        visual_status=validated.visual_status,
        a11y_status=validated.a11y_status,
        links_status=validated.links_status,
    )
    if validated.result_digest != recomputed:
        errors.append("browser_result_digest_mismatch")

    b = validated.binding
    if b.candidate_id != expected_binding.candidate_id:
        errors.append("browser_candidate_id_mismatch")
    if b.source_revision != expected_binding.source_revision:
        errors.append("browser_source_revision_mismatch")
    if b.content_digest != expected_binding.content_digest:
        errors.append("browser_content_digest_mismatch")
    if b.artifact_digest != expected_binding.artifact_digest:
        errors.append("browser_artifact_digest_mismatch")
    if b.fixture_id != expected_binding.fixture_id:
        errors.append("browser_fixture_id_mismatch")
    if b.browser_version != expected_binding.browser_version:
        errors.append("browser_version_mismatch")
    if require_real_browser_version and b.browser_version.strip().lower() in (
        _PLACEHOLDER_BROWSER_VERSIONS
    ):
        errors.append("browser_version_placeholder_rejected")

    elapsed = (evaluation_time - b.evaluated_at).total_seconds()
    if elapsed < 0:
        errors.append("browser_evidence_in_future")
    elif elapsed > max_age_hours * 3600:
        errors.append("browser_evidence_stale")

    if not allow_synthetic and b.evidence_classification != "production":
        errors.append("synthetic_browser_evidence_not_production_authorized")

    seen_names: set[str] = set()
    matrix_invalid = len(validated.viewports) != len(VIEWPORT_MATRIX)
    missing_measurement = False
    for vp in validated.viewports:
        if vp.name in seen_names:
            matrix_invalid = True
        seen_names.add(vp.name)
        expected_dims = _VIEWPORT_SPEC.get(vp.name)
        if expected_dims is None or (vp.width, vp.height) != expected_dims:
            matrix_invalid = True
        if vp.screenshot_sha256 is None:
            missing_measurement = True
    if seen_names != set(_VIEWPORT_SPEC) or matrix_invalid:
        errors.append("browser_viewport_matrix_invalid")

    if validated.links.cv_download_ok and validated.links.cv_sha256 is None:
        missing_measurement = True
    if missing_measurement:
        errors.append("browser_missing_measurement")

    if expected_cv_sha256 is not None and validated.links.cv_sha256 != expected_cv_sha256:
        errors.append("browser_cv_digest_mismatch")

    if (
        (validated.visual_status == QAGateStatus.PASS and _has_visual_defect(validated.viewports))
        or (validated.a11y_status == QAGateStatus.PASS and _has_a11y_defect(validated.a11y))
        or (validated.links_status == QAGateStatus.PASS and _has_link_defect(validated.links))
    ):
        errors.append("browser_contradictory_pass_status")

    if (
        validated.visual_status != QAGateStatus.PASS
        or validated.a11y_status != QAGateStatus.PASS
        or validated.links_status != QAGateStatus.PASS
    ):
        errors.append("browser_mandatory_gate_not_passing")

    return not errors, sorted(set(errors))


def build_browser_gate_results(
    evidence: BrowserGateEvidence | None,
) -> list[QAGateResult]:
    """Convert BrowserGateEvidence into the 3 canonical browser QAGateResult entries."""
    if evidence is None:
        return [
            QAGateResult(
                gate_id=gid,
                status=QAGateStatus.NOT_RUN,
                severity=QASeverity.CRITICAL,
                requirement_ids=["REQ-CON-006", "REQ-TST-001"],
                details={"reason": "browser_evidence_missing"},
            )
            for gid in ("qa_playwright_a11y", "qa_playwright_links", "qa_playwright_visual")
        ]

    vis_findings: list[QAFinding] = []
    for vp in evidence.viewports:
        if vp.horizontal_overflow:
            vis_findings.append(
                QAFinding(
                    code="browser_horizontal_overflow",
                    severity=QASeverity.CRITICAL,
                    location=f"browser.visual.{vp.name}",
                    requirement_id="REQ-TST-001",
                    detail="Viewport exhibits horizontal overflow.",
                )
            )
        if vp.broken_images > 0:
            vis_findings.append(
                QAFinding(
                    code="browser_broken_image",
                    severity=QASeverity.CRITICAL,
                    location=f"browser.visual.{vp.name}",
                    requirement_id="REQ-TST-001",
                    detail="Viewport contains one or more broken images.",
                )
            )
        if vp.clipped_primary or vp.missing_required_sections:
            vis_findings.append(
                QAFinding(
                    code="browser_layout_defect",
                    severity=QASeverity.CRITICAL,
                    location=f"browser.visual.{vp.name}",
                    requirement_id="REQ-TST-001",
                    detail="Viewport has clipped primary content or missing required sections.",
                )
            )

    a11y_findings: list[QAFinding] = []
    a = evidence.a11y
    if (
        a.violations_count > 0
        or a.violation_ids
        or a.missing_alt_images > 0
        or a.missing_form_labels > 0
    ):
        a11y_findings.append(
            QAFinding(
                code="browser_a11y_violation",
                severity=QASeverity.CRITICAL,
                location="browser.a11y",
                requirement_id="REQ-TST-001",
                detail="Automated accessibility checks reported one or more violations.",
            )
        )
    if a.missing_landmarks or a.heading_skip_detected or not a.keyboard_focus_visible:
        a11y_findings.append(
            QAFinding(
                code="browser_a11y_structure_or_focus_defect",
                severity=QASeverity.CRITICAL,
                location="browser.a11y",
                requirement_id="REQ-TST-001",
                detail="Page failed landmark, heading-order, or visible-focus checks.",
            )
        )
    if a.tap_target_violations > 0:
        a11y_findings.append(
            QAFinding(
                code="browser_mobile_tap_target_violation",
                severity=QASeverity.CRITICAL,
                location="browser.a11y.mobile",
                requirement_id="REQ-TST-001",
                detail="Interactive mobile tap targets fall below minimum sizing.",
            )
        )

    link_findings: list[QAFinding] = []
    lk = evidence.links
    if lk.broken_internal_links > 0:
        link_findings.append(
            QAFinding(
                code="browser_broken_internal_link",
                severity=QASeverity.CRITICAL,
                location="browser.links",
                requirement_id="REQ-TST-001",
                detail="One or more internal navigation links or anchors failed.",
            )
        )
    if lk.unsafe_url_schemes > 0 or lk.unexpected_external_requests > 0:
        link_findings.append(
            QAFinding(
                code="browser_unsafe_or_unexpected_url",
                severity=QASeverity.CRITICAL,
                location="browser.links",
                requirement_id="REQ-SEC-001",
                detail="Detected unsafe URL scheme or unexpected external destination.",
            )
        )
    if lk.private_document_exposed or not lk.cv_download_ok:
        link_findings.append(
            QAFinding(
                code="browser_cv_download_defect",
                severity=QASeverity.CRITICAL,
                location="browser.links.cv",
                requirement_id="REQ-SEC-001",
                detail="Public CV download failed verification or private document exposed.",
            )
        )

    vis_status = QAGateStatus.FAIL if vis_findings else evidence.visual_status
    a11y_status = QAGateStatus.FAIL if a11y_findings else evidence.a11y_status
    link_status = QAGateStatus.FAIL if link_findings else evidence.links_status

    return [
        QAGateResult(
            gate_id="qa_playwright_a11y",
            status=a11y_status,
            severity=QASeverity.CRITICAL,
            finding_codes=sorted({f.code for f in a11y_findings}),
            findings=a11y_findings,
            requirement_ids=["REQ-TST-001"],
            details={"manual_review_required": "true"},
        ),
        QAGateResult(
            gate_id="qa_playwright_links",
            status=link_status,
            severity=QASeverity.CRITICAL,
            finding_codes=sorted({f.code for f in link_findings}),
            findings=link_findings,
            requirement_ids=["REQ-SEC-001", "REQ-TST-001"],
        ),
        QAGateResult(
            gate_id="qa_playwright_visual",
            status=vis_status,
            severity=QASeverity.CRITICAL,
            finding_codes=sorted({f.code for f in vis_findings}),
            findings=vis_findings,
            requirement_ids=["REQ-CON-006", "REQ-TST-001"],
        ),
    ]


def build_browser_evidence_from_report(
    report: dict[str, Any],
    *,
    binding: BrowserQABinding,
    expected_cv_sha256: Sha256Digest | None = None,
    evaluation_time: datetime | None = None,
    allow_synthetic: bool = False,
) -> tuple[BrowserGateEvidence | None, list[QAGateResult], list[str]]:
    """Build and verify BrowserGateEvidence directly from Playwright JSON output."""
    if not isinstance(report, dict):
        return None, build_browser_gate_results(None), ["browser_report_malformed"]

    raw_neg = report.get("negative_checks")
    neg_errors: list[str] = []
    if not isinstance(raw_neg, dict):
        neg_errors.append("browser_negative_controls_missing")
    else:
        for key in sorted(REQUIRED_NEGATIVE_CONTROLS):
            if raw_neg.get(key) is not True:
                neg_errors.append(f"browser_negative_control_failed:{key}")

    try:
        viewports = [BrowserViewportResult.model_validate(v) for v in report.get("viewports", [])]
        a11y = BrowserA11yResult.model_validate(report.get("a11y"))
        links = BrowserLinkResult.model_validate(report.get("links"))
    except (ValidationError, TypeError):
        return (
            None,
            build_browser_gate_results(None),
            sorted(set(["browser_report_schema_invalid", *neg_errors])),
        )

    if not a11y.manual_review_required:
        neg_errors.append("browser_manual_a11y_review_flag_missing")

    raw_ver = str(report.get("browser_version", ""))
    raw_fixture = str(report.get("fixture_id", ""))
    if raw_ver != binding.browser_version:
        neg_errors.append("browser_report_version_mismatch")
    if raw_fixture != binding.fixture_id:
        neg_errors.append("browser_report_fixture_mismatch")

    visual_status = QAGateStatus.FAIL if _has_visual_defect(viewports) else QAGateStatus.PASS
    a11y_status = QAGateStatus.FAIL if _has_a11y_defect(a11y) else QAGateStatus.PASS
    links_status = QAGateStatus.FAIL if _has_link_defect(links) else QAGateStatus.PASS

    digest = compute_browser_result_digest(
        binding=binding,
        viewports=viewports,
        a11y=a11y,
        links=links,
        visual_status=visual_status,
        a11y_status=a11y_status,
        links_status=links_status,
    )
    evidence = BrowserGateEvidence(
        binding=binding,
        viewports=viewports,
        a11y=a11y,
        links=links,
        visual_status=visual_status,
        a11y_status=a11y_status,
        links_status=links_status,
        result_digest=digest,
    )
    _, verify_errors = verify_browser_evidence(
        evidence,
        expected_binding=binding,
        evaluation_time=evaluation_time or binding.evaluated_at,
        allow_synthetic=allow_synthetic,
        expected_cv_sha256=expected_cv_sha256,
        require_real_browser_version=True,
    )
    all_errors = sorted(set([*verify_errors, *neg_errors]))
    return evidence, build_browser_gate_results(evidence), all_errors


def render_synthetic_portfolio_html(*, variant: str = "valid") -> str:
    """Render deterministic synthetic portfolio HTML for hosted Playwright QA."""
    if variant == "overflow":
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Overflow Fixture</title></head><body><main>"
            "<h1>Overflow</h1><div style='width:2000px'>wide</div></main></body></html>"
        )
    if variant == "broken_link":
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Broken Link Fixture</title></head><body><main>"
            "<h1>Broken Link</h1><a href='#does-not-exist'>Jump</a></main></body></html>"
        )
    if variant == "missing_image":
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Missing Image Fixture</title></head><body><main>"
            "<h1>Missing Image</h1><img src='/missing.png' alt='Missing'></main></body></html>"
        )
    if variant == "a11y":
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>A11y Defect Fixture</title></head><body>"
            "<h3>Skipped heading</h3><img src='data:image/svg+xml;base64,PHN2Zy8+'>"
            "<input type='text'><a href='#' style='color:#ccc;background:#fff'>tiny</a>"
            "</body></html>"
        )
    if variant == "unsafe_link":
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Unsafe Link Fixture</title></head><body><main>"
            "<h1>Unsafe Link</h1><a href='javascript:alert(1)'>Bad</a></main></body></html>"
        )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>CareerOS Synthetic Portfolio</title>"
        "<style>"
        "*{box-sizing:border-box}body{margin:0;font-family:sans-serif;line-height:1.5;"
        "color:#111;background:#fff;max-width:100%;overflow-x:hidden}"
        "header,main,footer{max-width:960px;margin:0 auto;padding:16px}"
        "nav a,main a{display:inline-block;min-width:44px;min-height:44px;padding:10px 12px;"
        "color:#0044aa;text-decoration:underline}"
        "a:focus-visible{outline:3px solid #0044aa;outline-offset:2px}"
        "img{max-width:100%;height:auto}"
        "</style></head><body>"
        "<header><nav aria-label='Primary'>"
        "<a href='#projects'>Projects</a>"
        "<a href='#certifications'>Certifications</a>"
        "<a href='/cv/resume.pdf'>Download CV</a>"
        "</nav></header>"
        "<main>"
        "<h1>Synthetic Career Portfolio</h1>"
        "<section id='projects'><h2>Projects</h2>"
        "<article><h3>Deterministic Career Pipeline</h3>"
        "<p>Privacy-safe portfolio automation fixture.</p>"
        "<img src='data:image/svg+xml;base64,"
        "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI2NCIgaGVpZ2h0PSI2NCI+"
        "PHJlY3Qgd2lkdGg9IjY0IiBoZWlnaHQ9IjY0IiBmaWxsPSIjMDA0NGFhIi8+PC9zdmc+' "
        "alt='Project preview icon' width='64' height='64'>"
        "<a href='https://github.com/example-synth/careeros-synth-api'>Repository</a>"
        "</article></section>"
        "<section id='certifications'><h2>Certifications</h2>"
        "<p>Cloud Architecture Fundamentals — Active</p></section>"
        "</main>"
        "<footer><p>Synthetic fixture only.</p></footer>"
        "</body></html>"
    )


class _FixtureHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/cv/resume.pdf":
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(_SYNTHETIC_PDF_BYTES)))
            self.end_headers()
            self.wfile.write(_SYNTHETIC_PDF_BYTES)
            return
        if self.path == "/negative/bad-cv":
            body = b"not a pdf"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        variant_map = {
            "/": "valid",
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
        html = render_synthetic_portfolio_html(variant=variant).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, format: str, *args: object) -> None:
        return


def start_synthetic_browser_fixture_server() -> tuple[
    http.server.ThreadingHTTPServer, threading.Thread, str
]:
    """Start a loopback-only synthetic fixture server on an ephemeral port."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{port}"
