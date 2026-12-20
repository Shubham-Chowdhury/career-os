"""Groups A, B, C, and H tests for CV PDF/DOCX rendering, validation, and CLI (`MOD-06A`)."""

from __future__ import annotations

import json
import subprocess
import zipfile
from datetime import UTC, datetime
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from docx import Document

from careeros.cli import main as cli_main
from careeros.cv.models import (
    CVAudience,
    CVGenerationRequest,
    CVGenerationResult,
    CVTemplateConfig,
)
from careeros.cv.render_docx import (
    _add_validated_hyperlink,
    convert_docx_to_pdf_for_page_check,
    render_docx_bytes,
)
from careeros.cv.render_models import (
    CV_RENDER_SCHEMA_VERSION,
    FALLBACK_FONT_FAMILY,
    RenderFormat,
    RenderLimits,
)
from careeros.cv.render_pdf import (
    build_typst_data_payload,
    detect_typst_version,
    load_packaged_typst_template,
    render_pdf_bytes,
    resolve_approved_font_family,
)
from careeros.cv.render_service import render_cv_documents
from careeros.cv.render_validation import (
    validate_docx_artifact,
    validate_pdf_artifact,
    verify_cross_format_parity,
)
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.cv.validation import strip_to_renderer_safe
from careeros.errors import CVRenderingError
from careeros.knowledge.snapshot import KnowledgeSnapshot


def _ready_public_fixture() -> tuple[KnowledgeSnapshot, CVGenerationRequest, CVGenerationResult]:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    res = generate_cv_candidate(snap, req)
    assert res.status == "ready" and res.document is not None
    return snap, req, res


def test_group_a_contracts_and_packaged_template_resource() -> None:
    tmpl_src, tmpl_digest = load_packaged_typst_template()
    assert 'json("data.json")' in tmpl_src
    assert tmpl_digest.startswith("sha256:") and len(tmpl_digest) == 71
    assert CV_RENDER_SCHEMA_VERSION == "1.0.0"

    # Font resolution: approved, fallback, and strict rejection
    with patch("careeros.cv.render_pdf._system_font_installed", return_value=False):
        font_fb, warns_fb = resolve_approved_font_family("Inter", allow_fallback=True)
        assert font_fb == FALLBACK_FONT_FAMILY
        assert any("font_fallback:Inter" in w for w in warns_fb)

    with patch("careeros.cv.render_pdf._system_font_installed", return_value=True):
        font_ok, warns_ok = resolve_approved_font_family("Inter", allow_fallback=True)
        assert font_ok == "Inter" and warns_ok == []

    font_lib, warns_lib = resolve_approved_font_family("Liberation Sans", allow_fallback=False)
    assert font_lib == "Liberation Sans" and warns_lib == []

    with pytest.raises(CVRenderingError) as exc_font:
        resolve_approved_font_family("UnapprovedComicFont", allow_fallback=False)
    assert exc_font.value.code == "FONT_NOT_APPROVED"

    font_un, warns_un = resolve_approved_font_family("UnknownFont", allow_fallback=True)
    assert font_un == FALLBACK_FONT_FAMILY and warns_un


def test_group_b_real_typst_pdf_and_error_paths(tmp_path: Path) -> None:
    snap, req, cv_res = _ready_public_fixture()
    assert cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document

    # Real hosted Typst compilation (A4 + LETTER)
    pdf_bytes, typst_ver, font_used, _ = render_pdf_bytes(view, req.template)
    assert pdf_bytes.startswith(b"%PDF-")
    assert typst_ver
    assert font_used

    val, extracted = validate_pdf_artifact(pdf_bytes, view, req.template)
    assert val.valid is True, val.errors
    assert val.page_count == 1
    assert val.paper_size_ok is True
    assert val.extracted_text_chars > 50
    assert "Synthetic" in extracted

    letter_tmpl = req.template.model_copy(
        update={"paper_size": "LETTER", "heading_style": "uppercase", "bullet_marker": "*"}
    )
    letter_pdf, _, _, _ = render_pdf_bytes(view, letter_tmpl)
    val_let, _ = validate_pdf_artifact(letter_pdf, view, letter_tmpl)
    assert val_let.valid is True, val_let.errors
    assert val_let.paper_size_ok is True

    # Missing executable
    with (
        patch("careeros.cv.render_pdf.shutil.which", return_value=None),
        pytest.raises(CVRenderingError) as exc_miss,
    ):
        render_pdf_bytes(view, req.template)
    assert exc_miss.value.code == "TYPST_MISSING"

    # Version check errors
    with (
        patch(
            "careeros.cv.render_pdf.subprocess.run",
            side_effect=OSError("boom"),
        ),
        pytest.raises(CVRenderingError) as exc_v_os,
    ):
        detect_typst_version("/usr/local/bin/typst")
    assert exc_v_os.value.code == "TYPST_VERSION_ERROR"

    with (
        patch(
            "careeros.cv.render_pdf.subprocess.run",
            return_value=MagicMock(returncode=1, stdout=""),
        ),
        pytest.raises(CVRenderingError) as exc_v_rc,
    ):
        detect_typst_version("/usr/local/bin/typst")
    assert exc_v_rc.value.code == "TYPST_VERSION_ERROR"

    with (
        patch(
            "careeros.cv.render_pdf.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="typst unknown"),
        ),
        pytest.raises(CVRenderingError) as exc_v_parse,
    ):
        detect_typst_version("/usr/local/bin/typst")
    assert exc_v_parse.value.code == "TYPST_VERSION_ERROR"

    # Payload size limit
    tiny = RenderLimits(max_input_json_bytes=4096)
    big_view = view.model_copy(
        update={
            "contact": view.contact.model_copy(update={"headline": "A" * 5000}),
        }
    )
    with (
        patch("careeros.cv.render_pdf.detect_typst_version", return_value="0.14.2"),
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/local/bin/typst"),
        pytest.raises(CVRenderingError) as exc_in,
    ):
        render_pdf_bytes(big_view, req.template, limits=tiny)
    assert exc_in.value.code == "RENDER_INPUT_LIMIT"

    # Compile timeout, OSError, non-zero exit, missing/empty output
    with (
        patch("careeros.cv.render_pdf.detect_typst_version", return_value="0.14.2"),
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/local/bin/typst"),
        patch(
            "careeros.cv.render_pdf.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["typst"], timeout=5),
        ),
        pytest.raises(CVRenderingError) as exc_to,
    ):
        render_pdf_bytes(view, req.template)
    assert exc_to.value.code == "PDF_RENDER_TIMEOUT"

    with (
        patch("careeros.cv.render_pdf.detect_typst_version", return_value="0.14.2"),
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/local/bin/typst"),
        patch("careeros.cv.render_pdf.subprocess.run", side_effect=OSError("no exec")),
        pytest.raises(CVRenderingError) as exc_os,
    ):
        render_pdf_bytes(view, req.template)
    assert exc_os.value.code == "PDF_RENDER_ERROR"

    with (
        patch("careeros.cv.render_pdf.detect_typst_version", return_value="0.14.2"),
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/local/bin/typst"),
        patch(
            "careeros.cv.render_pdf.subprocess.run",
            return_value=MagicMock(returncode=1, stderr="raw error"),
        ),
        pytest.raises(CVRenderingError) as exc_cmp,
    ):
        render_pdf_bytes(view, req.template)
    assert exc_cmp.value.code == "PDF_COMPILE_FAILED"

    with (
        patch("careeros.cv.render_pdf.detect_typst_version", return_value="0.14.2"),
        patch("careeros.cv.render_pdf.shutil.which", return_value="/usr/local/bin/typst"),
        patch(
            "careeros.cv.render_pdf.subprocess.run",
            return_value=MagicMock(returncode=0, stderr=""),
        ),
        pytest.raises(CVRenderingError) as exc_empty,
    ):
        render_pdf_bytes(view, req.template)
    assert exc_empty.value.code == "PDF_EMPTY_OUTPUT"

    # Build payload excludes internal IDs
    payload = build_typst_data_payload(view, req.template, font_family_used="Liberation Sans")
    raw_p = json.dumps(payload)
    assert "ev_cvpub01" not in raw_p and "appr_" not in raw_p

    # Validate invalid PDF header, corrupt PDF, and forbidden token
    bad_hdr, _ = validate_pdf_artifact(b"NOTPDF", view, req.template)
    assert not bad_hdr.valid and "invalid_pdf_header" in bad_hdr.errors
    bad_parse, _ = validate_pdf_artifact(b"%PDF-1.4 corrupt", view, req.template)
    assert not bad_parse.valid and "pdf_parse_failed" in bad_parse.errors
    js_pdf = pdf_bytes + b"\n/JavaScript (alert(1))\n"
    bad_js, _ = validate_pdf_artifact(js_pdf, view, req.template)
    assert not bad_js.valid and "pdf_forbidden_token:JavaScript" in bad_js.errors

    _ = tmp_path


def test_group_c_real_docx_validation_and_malicious_packages() -> None:
    _, req, cv_res = _ready_public_fixture()
    assert cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document

    docx_bytes, docx_ver, _, _ = render_docx_bytes(view, req.template)
    assert docx_bytes and docx_ver
    val, extracted = validate_docx_artifact(docx_bytes, view, req.template)
    assert val.valid is True, val.errors
    assert val.extracted_text_chars > 50
    assert view.contact.full_name in extracted

    # Letter + uppercase heading style
    let_tmpl = req.template.model_copy(
        update={"paper_size": "LETTER", "heading_style": "uppercase"}
    )
    let_docx, _, _, _ = render_docx_bytes(view, let_tmpl)
    val_let, _ = validate_docx_artifact(let_docx, view, let_tmpl)
    assert val_let.valid is True, val_let.errors

    # Unsafe hyperlink rejected
    d = Document()
    p = d.add_paragraph()
    with pytest.raises(CVRenderingError) as exc_url:
        _add_validated_hyperlink(
            p,
            text="bad",
            url="javascript:alert(1)",
            font_name="Liberation Sans",
            font_size_pt=10.0,
        )
    assert exc_url.value.code == "UNSAFE_HYPERLINK"

    # Malicious macro + unexpected external relationship + corrupt ZIP
    bad_zip, _ = validate_docx_artifact(b"not a zip", view, req.template)
    assert not bad_zip.valid and "docx_invalid_zip" in bad_zip.errors

    empty_b, _ = validate_docx_artifact(b"", view, req.template)
    assert not empty_b.valid and "docx_empty_bytes" in empty_b.errors

    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("word/vbaProject.bin", b"macro")
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<Relationships><Relationship Id="rId1" TargetMode="External" '
            'Target="https://evil.example.com/track"/></Relationships>',
        )
    mal_val, _ = validate_docx_artifact(buf.getvalue(), view, req.template)
    assert not mal_val.valid
    assert "docx_macro_or_binary_embedded" in mal_val.errors
    assert "docx_unexpected_external_relationship" in mal_val.errors

    # LibreOffice unavailable fallback reports unverified cleanly
    with patch("careeros.cv.render_docx.shutil.which", return_value=None):
        lo_pdf, lo_ver, lo_warn = convert_docx_to_pdf_for_page_check(docx_bytes)
        assert lo_pdf is None and lo_ver is None
        assert "docx_pagination_unverified:libreoffice_unavailable" in lo_warn

    # Parity check mismatch detection
    ok_par, errs_par = verify_cross_format_parity(
        view, pdf_text=extracted, docx_text="unrelated text"
    )
    assert not ok_par and errs_par


def test_group_h_cli_render_demo_and_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out_dir = tmp_path / "render_out"
    monkeypatch.chdir(tmp_path)  # Execute outside source tree

    stdout_s = StringIO()
    stderr_s = StringIO()
    rc = cli_main(
        ["cv", "render-demo", "--output-dir", str(out_dir)],
        stdout=stdout_s,
        stderr=stderr_s,
    )
    assert rc == 0, stderr_s.getvalue()
    data = json.loads(stdout_s.getvalue())
    assert data["status"] == "rendered"
    assert data["synthetic"] is True
    assert data["parity_ok"] is True
    assert len(data["artifacts"]) == 2
    for art in data["artifacts"]:
        f = out_dir / art["filename"]
        assert f.is_file() and f.stat().st_size == art["byte_size"]

    # Non-zero exit on render failure
    fail_out = StringIO()
    fail_err = StringIO()
    with patch(
        "careeros.cli.run_synthetic_cv_render_demo",
        return_value={"status": "blocked", "blockers": ["TYPST_MISSING"]},
    ):
        rc_fail = cli_main(
            ["cv", "render-demo", "--output-dir", str(out_dir)],
            stdout=fail_out,
            stderr=fail_err,
        )
    assert rc_fail == 2
    assert json.loads(fail_out.getvalue())["error_code"] == "CV_RENDER_FAILED"

    # Public render_cv_documents smoke with full CVGenerationResult
    snap, req, cv_res = _ready_public_fixture()
    assert cv_res.document is not None
    res = render_cv_documents(
        snap,
        req,
        cv_res,
        output_dir=tmp_path / "direct_out",
        formats=(RenderFormat.PDF, RenderFormat.DOCX),
    )
    assert res.status == "rendered", res.blockers
    assert res.parity_ok is True
    expected_digest = strip_to_renderer_safe(cv_res.document).content_digest
    assert res.final_content_digest == expected_digest
    assert len(res.artifacts) == 2
    _ = CVTemplateConfig()
