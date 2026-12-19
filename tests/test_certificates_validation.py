"""Tests for certificate input validation, policy bounds, and OCR subprocess adapter."""

from __future__ import annotations

import os
import subprocess
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from PIL import Image
from pydantic import ValidationError
from pypdf import PdfWriter

from careeros.certificates.models import CertificateDocumentFormat, CertificateProcessingPolicy
from careeros.certificates.ocr import TesseractSubprocessEngine, parse_tesseract_tsv
from careeros.certificates.validation import (
    detect_magic_format,
    validate_certificate_file,
)
from careeros.errors import CertificateProcessingError, CertificateQuarantineError


def _png_bytes(width: int = 32, height: int = 32) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (width, height), color=(255, 255, 255)).save(buf, format="PNG")
    return buf.getvalue()


def _jpeg_bytes(width: int = 32, height: int = 32) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (width, height), color=(240, 240, 240)).save(buf, format="JPEG")
    return buf.getvalue()


def _pdf_bytes(pages: int = 1, *, password: str | None = None) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=200, height=200)
    if password is not None:
        writer.encrypt(password)
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_policy_rejects_invalid_timeout_ordering() -> None:
    with pytest.raises(ValidationError):
        CertificateProcessingPolicy(
            ocr_timeout_per_page_seconds=40.0,
            ocr_timeout_per_document_seconds=20.0,
        )


def test_magic_byte_detection() -> None:
    assert detect_magic_format(_pdf_bytes()) == CertificateDocumentFormat.PDF
    assert detect_magic_format(_png_bytes()) == CertificateDocumentFormat.PNG
    assert detect_magic_format(_jpeg_bytes()) == CertificateDocumentFormat.JPEG
    assert detect_magic_format(b"NOT_A_CERT") is None


def test_validate_valid_png_jpeg_and_pdf(tmp_path: Path) -> None:
    png_file = tmp_path / "cert.png"
    png_file.write_bytes(_png_bytes(40, 20))
    res_png = validate_certificate_file(png_file, root_dir=tmp_path)
    assert res_png.detected_format == CertificateDocumentFormat.PNG
    assert res_png.image_width == 40
    assert res_png.image_height == 20

    jpg_file = tmp_path / "cert.jpg"
    jpg_file.write_bytes(_jpeg_bytes(30, 30))
    res_jpg = validate_certificate_file(jpg_file, root_dir=tmp_path)
    assert res_jpg.detected_format == CertificateDocumentFormat.JPEG

    pdf_file = tmp_path / "cert.pdf"
    pdf_file.write_bytes(_pdf_bytes(pages=2))
    res_pdf = validate_certificate_file(pdf_file, root_dir=tmp_path)
    assert res_pdf.detected_format == CertificateDocumentFormat.PDF
    assert res_pdf.page_count == 2


def test_validate_quarantines_empty_oversize_and_mismatch(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.pdf"
    empty_file.write_bytes(b"")
    with pytest.raises(CertificateQuarantineError) as exc_empty:
        validate_certificate_file(empty_file, root_dir=tmp_path)
    assert exc_empty.value.code == "EMPTY_FILE"

    mismatch_file = tmp_path / "fake.pdf"
    mismatch_file.write_bytes(_png_bytes())
    with pytest.raises(CertificateQuarantineError) as exc_mismatch:
        validate_certificate_file(mismatch_file, root_dir=tmp_path)
    assert exc_mismatch.value.code == "FORMAT_MISMATCH"

    policy = CertificateProcessingPolicy(max_document_bytes=1024)
    big_file = tmp_path / "big.pdf"
    big_file.write_bytes(_pdf_bytes(pages=1) + b"0" * 2048)
    with pytest.raises(CertificateQuarantineError) as exc_big:
        validate_certificate_file(big_file, root_dir=tmp_path, policy=policy)
    assert exc_big.value.code == "FILE_SIZE_LIMIT_EXCEEDED"


def test_validate_quarantines_encrypted_malformed_and_page_limit_pdf(tmp_path: Path) -> None:
    enc_pdf = tmp_path / "encrypted.pdf"
    enc_pdf.write_bytes(_pdf_bytes(password="secret"))
    with pytest.raises(CertificateQuarantineError) as exc_enc:
        validate_certificate_file(enc_pdf, root_dir=tmp_path)
    assert exc_enc.value.code == "ENCRYPTED_PDF"

    bad_pdf = tmp_path / "malformed.pdf"
    bad_pdf.write_bytes(b"%PDF-1.4\ncorrupted-body")
    with pytest.raises(CertificateQuarantineError) as exc_bad:
        validate_certificate_file(bad_pdf, root_dir=tmp_path)
    assert exc_bad.value.code == "MALFORMED_PDF"

    policy = CertificateProcessingPolicy(max_pages_per_pdf=2)
    many_pages = tmp_path / "many.pdf"
    many_pages.write_bytes(_pdf_bytes(pages=3))
    with pytest.raises(CertificateQuarantineError) as exc_pages:
        validate_certificate_file(many_pages, root_dir=tmp_path, policy=policy)
    assert exc_pages.value.code == "PDF_PAGE_LIMIT_EXCEEDED"


def test_validate_quarantines_image_pixel_and_dimension_limits(tmp_path: Path) -> None:
    policy = CertificateProcessingPolicy(
        max_image_pixels=100_000,
        max_rendered_width=300,
        max_rendered_height=300,
    )
    wide_png = tmp_path / "wide.png"
    wide_png.write_bytes(_png_bytes(width=400, height=10))
    with pytest.raises(CertificateQuarantineError) as exc_dim:
        validate_certificate_file(wide_png, root_dir=tmp_path, policy=policy)
    assert exc_dim.value.code == "IMAGE_DIMENSION_LIMIT_EXCEEDED"


def test_validate_rejects_traversal_git_and_symlink(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside_cert.png"
    outside.write_bytes(_png_bytes())
    try:
        with pytest.raises(CertificateQuarantineError) as exc_trav:
            validate_certificate_file(outside, root_dir=tmp_path)
        assert exc_trav.value.code == "PATH_TRAVERSAL_REJECTED"
    finally:
        outside.unlink(missing_ok=True)

    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    git_cert = git_dir / "cert.png"
    git_cert.write_bytes(_png_bytes())
    with pytest.raises(CertificateQuarantineError) as exc_git:
        validate_certificate_file(git_cert, root_dir=tmp_path)
    assert exc_git.value.code == "GIT_PATH_REJECTED"

    target = tmp_path / "real.png"
    target.write_bytes(_png_bytes())
    link = tmp_path / "link.png"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this host.")
    with pytest.raises(CertificateQuarantineError) as exc_sym:
        validate_certificate_file(link, root_dir=tmp_path)
    assert exc_sym.value.code == "SYMLINK_REJECTED"


def test_parse_tesseract_tsv_computes_confidence_and_text() -> None:
    tsv = (
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\t"
        "width\theight\tconf\ttext\n"
        "5\t1\t1\t1\t1\t1\t10\t10\t40\t12\t95\tTitle:\n"
        "5\t1\t1\t1\t1\t2\t60\t10\t60\t12\t90\tPython\n"
        "5\t1\t1\t1\t2\t1\t10\t30\t50\t12\t60\tIssuer:\n"
    )
    parsed = parse_tesseract_tsv(tsv)
    assert parsed.text == "Title: Python\nIssuer:"
    assert parsed.word_count == 3
    assert parsed.low_confidence_words == 1
    assert parsed.mean_confidence == pytest.approx(0.8167, abs=1e-4)


def test_tesseract_subprocess_timeout_and_errors(tmp_path: Path) -> None:
    img = tmp_path / "sample.png"
    img.write_bytes(_png_bytes())

    with pytest.raises(CertificateProcessingError) as exc_lang:
        TesseractSubprocessEngine(language="eng;rm")
    assert exc_lang.value.code == "INVALID_OCR_LANGUAGE"

    engine = TesseractSubprocessEngine(executable_path="/usr/bin/tesseract")
    mock_proc = MagicMock()
    mock_proc.pid = 424242
    mock_proc.communicate.side_effect = [
        subprocess.TimeoutExpired(cmd=["tesseract"], timeout=1.0),
        ("", ""),
    ]
    with (
        patch("careeros.certificates.ocr.subprocess.Popen", return_value=mock_proc),
        patch.object(os, "killpg", create=True) if os.name != "nt" else patch.object(
            mock_proc, "kill"
        ),
    ):
        with pytest.raises(CertificateProcessingError) as exc_timeout:
            engine.recognize_image(img, timeout_seconds=1.0)
        assert exc_timeout.value.code == "OCR_TIMEOUT"

    mock_fail = MagicMock()
    mock_fail.returncode = 2
    mock_fail.communicate.return_value = ("", "err")
    with patch("careeros.certificates.ocr.subprocess.Popen", return_value=mock_fail):
        with pytest.raises(CertificateProcessingError) as exc_fail:
            engine.recognize_image(img, timeout_seconds=5.0)
        assert exc_fail.value.code == "OCR_EXECUTION_FAILED"
