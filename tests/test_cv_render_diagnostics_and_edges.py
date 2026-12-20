"""Synthetic Typst compilation diagnostic and render error-boundary tests (`MOD-06A`)."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import shutil
import subprocess
import tempfile
import zipfile
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from careeros.cv.models import CVAudience, CVGenerationRequest
from careeros.cv.render_docx import (
    convert_docx_to_pdf_for_page_check,
    get_python_docx_version,
    render_docx_bytes,
)
from careeros.cv.render_models import (
    DEFAULT_TEMPLATE_RESOURCE,
    FALLBACK_FONT_FAMILY,
    RenderFormat,
    RenderLimits,
)
from careeros.cv.render_pdf import (
    _system_font_installed,
    build_typst_data_payload,
    load_packaged_typst_template,
    render_pdf_bytes,
)
from careeros.cv.render_service import render_cv_documents
from careeros.cv.render_validation import validate_docx_artifact, validate_pdf_artifact
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.errors import CVRenderingError


def test_fix004_synthetic_typst_compile_diagnostic() -> None:
    """Compile packaged template with synthetic JSON; expose bounded stderr only on failure."""
    typst_bin = shutil.which("typst")
    assert typst_bin is not None, "Pinned Typst executable is required on hosted CI."

    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    cv_res = generate_cv_candidate(snap, req)
    assert cv_res.status == "ready" and cv_res.renderer_safe_document is not None

    template_src, _ = load_packaged_typst_template()
    payload = build_typst_data_payload(
        cv_res.renderer_safe_document,
        req.template,
        font_family_used=FALLBACK_FONT_FAMILY,
    )
    raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="careeros_typst_diag_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        tmpl_path = tmp_dir / DEFAULT_TEMPLATE_RESOURCE
        data_path = tmp_dir / "data.json"
        out_path = tmp_dir / "synthetic.pdf"
        tmpl_path.write_text(template_src, encoding="utf-8")
        data_path.write_bytes(raw_json)

        cmd = [typst_bin, "compile", "--root", str(tmp_dir), "--format", "pdf"]
        if Path("/usr/share/fonts").is_dir():
            cmd.extend(["--font-path", "/usr/share/fonts"])
        cmd.extend([str(tmpl_path), str(out_path)])

        proc = subprocess.run(
            cmd,
            shell=False,
            cwd=str(tmp_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
        )
        diag = (proc.stderr or proc.stdout or "")[:1000]
        assert proc.returncode == 0, f"Synthetic Typst compile failed ({proc.returncode}): {diag}"
        assert out_path.is_file() and out_path.stat().st_size > 0


def test_render_pdf_edge_branches() -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    cv_res = generate_cv_candidate(snap, req)
    assert cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document

    # Missing packaged template resource
    with (
        patch("careeros.cv.render_pdf.importlib_resources.files", side_effect=FileNotFoundError),
        pytest.raises(CVRenderingError) as exc_tmpl,
    ):
        load_packaged_typst_template()
    assert exc_tmpl.value.code == "TEMPLATE_NOT_FOUND"

    # System font detection: missing fc-list, timeout, and found
    with patch("careeros.cv.render_pdf.shutil.which", return_value=None):
        assert _system_font_installed("Inter") is False
    with (
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/bin/fc-list"),
        patch(
            "careeros.cv.render_pdf.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["fc-list"], timeout=5),
        ),
    ):
        assert _system_font_installed("Inter") is False
    with (
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/bin/fc-list"),
        patch(
            "careeros.cv.render_pdf.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="Inter\n"),
        ),
    ):
        assert _system_font_installed("Inter") is True

    # Oversized PDF rejected cleanly using real temp-file size check (no global Path mocks)
    tiny = RenderLimits(max_pdf_bytes=16_384)

    def _write_oversized_pdf(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        Path(cmd[-1]).write_bytes(b"%PDF-1.4\n" + (b"0" * 20_000))
        return MagicMock(returncode=0, stderr="")

    with (
        patch("careeros.cv.render_pdf.detect_typst_version", return_value="0.14.2"),
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/local/bin/typst"),
        patch("careeros.cv.render_pdf.subprocess.run", side_effect=_write_oversized_pdf),
    ):
        with pytest.raises(CVRenderingError) as exc_big:
            render_pdf_bytes(view, req.template, limits=tiny)
        assert exc_big.value.code == "PDF_OUTPUT_LIMIT"

    # Zero-byte PDF output rejected cleanly
    def _write_empty_pdf(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        Path(cmd[-1]).write_bytes(b"")
        return MagicMock(returncode=0, stderr="")

    with (
        patch("careeros.cv.render_pdf.detect_typst_version", return_value="0.14.2"),
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/local/bin/typst"),
        patch("careeros.cv.render_pdf.subprocess.run", side_effect=_write_empty_pdf),
    ):
        with pytest.raises(CVRenderingError) as exc_zero:
            render_pdf_bytes(view, req.template)
        assert exc_zero.value.code == "PDF_EMPTY_OUTPUT"


def test_render_docx_edge_branches() -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    cv_res = generate_cv_candidate(snap, req)
    assert cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document

    # PackageNotFoundError fallback
    with patch(
        "careeros.cv.render_docx.importlib_metadata.version",
        side_effect=importlib_metadata.PackageNotFoundError("python-docx"),
    ):
        assert get_python_docx_version() == "unknown"

    # Oversized DOCX rejected cleanly
    tiny = RenderLimits(max_docx_bytes=16_384)
    with pytest.raises(CVRenderingError) as exc_sz:
        render_docx_bytes(view, req.template, limits=tiny)
    assert exc_sz.value.code == "DOCX_OUTPUT_LIMIT"

    # LibreOffice version check error and conversion failure
    with (
        patch("careeros.cv.render_docx.shutil.which", return_value="/usr/bin/libreoffice"),
        patch(
            "careeros.cv.render_docx.subprocess.run",
            side_effect=OSError("no exec"),
        ),
    ):
        pdf_b, lo_v, lo_w = convert_docx_to_pdf_for_page_check(b"fake")
        assert pdf_b is None and lo_v is None
        assert "docx_pagination_unverified:libreoffice_version_failed" in lo_w

    with (
        patch("careeros.cv.render_docx.shutil.which", return_value="/usr/bin/libreoffice"),
        patch(
            "careeros.cv.render_docx.subprocess.run",
            side_effect=[
                MagicMock(returncode=0, stdout="LibreOffice 24.2.7"),
                MagicMock(returncode=1, stderr="convert failed"),
            ],
        ),
    ):
        pdf_b, lo_v, lo_w = convert_docx_to_pdf_for_page_check(b"fake")
        assert pdf_b is None and lo_v == "24.2.7"
        assert "docx_pagination_unverified:libreoffice_conversion_failed" in lo_w

    with (
        patch("careeros.cv.render_docx.shutil.which", return_value="/usr/bin/libreoffice"),
        patch(
            "careeros.cv.render_docx.subprocess.run",
            side_effect=[
                MagicMock(returncode=0, stdout="LibreOffice 24.2.7"),
                subprocess.TimeoutExpired(cmd=["libreoffice"], timeout=5),
            ],
        ),
    ):
        pdf_b, lo_v, lo_w = convert_docx_to_pdf_for_page_check(b"fake", timeout_seconds=5)
        assert pdf_b is None and lo_v == "24.2.7"
        assert "docx_pagination_unverified:libreoffice_timeout_or_error" in lo_w


def test_render_validation_and_service_error_boundaries(tmp_path: Path) -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    cv_res = generate_cv_candidate(snap, req)
    assert cv_res.status == "ready" and cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document

    # DOCX missing document.xml and ZIP entry limit
    buf_nodoc = BytesIO()
    with zipfile.ZipFile(buf_nodoc, "w") as zf:
        zf.writestr("other.xml", "<root/>")
    val_nodoc, _ = validate_docx_artifact(buf_nodoc.getvalue(), view, req.template)
    assert not val_nodoc.valid and "docx_missing_document_xml" in val_nodoc.errors

    buf_many = BytesIO()
    with zipfile.ZipFile(buf_many, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        for i in range(12):
            zf.writestr(f"word/extra_{i}.xml", "<x/>")
    val_many, _ = validate_docx_artifact(
        buf_many.getvalue(),
        view,
        req.template,
        limits=RenderLimits(max_docx_zip_entries=10),
    )
    assert not val_many.valid and "docx_zip_entry_limit_exceeded" in val_many.errors

    # DOCX unsafe external rel and secret leak inside XML
    buf_bad = BytesIO()
    with zipfile.ZipFile(buf_bad, "w") as zf:
        zf.writestr("word/document.xml", "<w:document>ev_leak01</w:document>")
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<Relationships><Relationship Id="rId1" TargetMode="External" '
            'Target="http://insecure.example/x"/></Relationships>',
        )
    val_bad, _ = validate_docx_artifact(buf_bad.getvalue(), view, req.template)
    assert not val_bad.valid
    assert "docx_xml_secret_or_internal_id_leak" in val_bad.errors
    assert "docx_unsafe_external_relationship" in val_bad.errors

    # Missing template blocks render_cv_documents cleanly
    with patch(
        "careeros.cv.render_service.load_packaged_typst_template",
        side_effect=CVRenderingError("missing", code="TEMPLATE_NOT_FOUND"),
    ):
        r_tmpl = render_cv_documents(snap, req, cv_res, output_dir=tmp_path / "mt")
        assert r_tmpl.status == "blocked" and r_tmpl.blockers == ["TEMPLATE_NOT_FOUND"]

    # render_pdf_bytes failure blocks cleanly
    with patch(
        "careeros.cv.render_service.render_pdf_bytes",
        side_effect=CVRenderingError("compile failed", code="PDF_COMPILE_FAILED"),
    ):
        r_pdf = render_cv_documents(
            snap, req, cv_res, output_dir=tmp_path / "pf", formats=(RenderFormat.PDF,)
        )
        assert r_pdf.status == "blocked" and r_pdf.blockers == ["PDF_COMPILE_FAILED"]

    # render_docx_bytes failure blocks cleanly
    with patch(
        "careeros.cv.render_service.render_docx_bytes",
        side_effect=CVRenderingError("docx failed", code="DOCX_OUTPUT_LIMIT"),
    ):
        r_docx = render_cv_documents(
            snap, req, cv_res, output_dir=tmp_path / "df", formats=(RenderFormat.DOCX,)
        )
        assert r_docx.status == "blocked" and r_docx.blockers == ["DOCX_OUTPUT_LIMIT"]

    # Wall-clock budget exceeded blocks cleanly
    with patch("careeros.cv.render_service.time.monotonic", side_effect=[0.0, 999.0]):
        r_wc = render_cv_documents(
            snap, req, cv_res, output_dir=tmp_path / "wc", formats=(RenderFormat.PDF,)
        )
        assert r_wc.status == "blocked"
        assert r_wc.blockers == ["render_wall_clock_budget_exceeded"]

    # PDF size exceeded rejected early before PdfReader parsing
    with patch("careeros.cv.render_validation.PdfReader") as mock_pdf_reader:
        tiny_val, _ = validate_pdf_artifact(
            b"%PDF-1.4\n" + (b"0" * 20_000),
            view,
            req.template,
            limits=RenderLimits(max_pdf_bytes=16_384),
        )
    assert not tiny_val.valid and tiny_val.errors == ["pdf_exceeds_size_limit"]
    mock_pdf_reader.assert_not_called()
