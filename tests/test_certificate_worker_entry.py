"""Focused unit tests for worker_entry.py (FIX-004 Groups A-E)."""

from __future__ import annotations

import builtins
import json
import os
import signal
import sys
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from PIL import Image
from pypdf import PdfWriter

from careeros.certificates import worker_entry


def _png_bytes(w: int = 32, h: int = 32) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (w, h), color=(255, 255, 255)).save(buf, format="PNG")
    return buf.getvalue()


def _jpeg_bytes(w: int = 32, h: int = 32) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (w, h), color=(240, 240, 240)).save(buf, format="JPEG")
    return buf.getvalue()


def _pdf_bytes(pages: int = 1) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=200, height=200)
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _write_req(in_dir: Path, overrides: dict[str, Any] | None = None) -> None:
    payload: dict[str, Any] = {
        "detected_format": "pdf",
        "max_pages_per_pdf": 5,
        "max_image_pixels": 1_000_000,
        "max_rendered_width": 1000,
        "max_rendered_height": 1000,
        "sparse_page_min_chars": 40,
        "render_dpi": 150,
        "max_extracted_chars_per_document": 5000,
        "ocr_timeout_per_page_seconds": 10.0,
        "ocr_timeout_per_document_seconds": 20.0,
    }
    if overrides:
        payload.update(overrides)
    (in_dir / "request.json").write_text(json.dumps(payload), encoding="utf-8")


# --- Group A: resource limits and process boundaries ---


def test_apply_posix_rlimits_success_failure_and_importerror() -> None:
    fake_res = MagicMock()
    fake_res.RLIMIT_CPU = 1
    fake_res.RLIMIT_FSIZE = 2
    with patch.dict(sys.modules, {"resource": fake_res}):
        worker_entry._apply_posix_rlimits()
    assert fake_res.setrlimit.call_count == 2

    fake_res.setrlimit.side_effect = ValueError("cannot lower")
    with patch.dict(sys.modules, {"resource": fake_res}):
        worker_entry._apply_posix_rlimits()

    orig_import = builtins.__import__

    def _no_resource(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "resource":
            raise ImportError("no resource")
        return orig_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=_no_resource):
        worker_entry._apply_posix_rlimits()


def test_kill_proc_group_and_stream_close_errors() -> None:
    proc = MagicMock()
    proc.pid = 77777
    with (
        patch.object(os, "killpg", create=True) as mock_killpg,
        patch.object(signal, "SIGKILL", 9, create=True),
    ):
        worker_entry._kill_proc_group(proc)
        mock_killpg.assert_called_once_with(77777, 9)
        proc.kill.assert_not_called()

    # ProcessLookupError returns without calling proc.kill()
    proc.reset_mock()
    with (
        patch.object(os, "killpg", create=True, side_effect=ProcessLookupError),
        patch.object(signal, "SIGKILL", 9, create=True),
    ):
        worker_entry._kill_proc_group(proc)
    proc.kill.assert_not_called()

    # OSError falls back to proc.kill()
    proc.reset_mock()
    with (
        patch.object(os, "killpg", create=True, side_effect=OSError),
        patch.object(signal, "SIGKILL", 9, create=True),
    ):
        worker_entry._kill_proc_group(proc)
    proc.kill.assert_called_once()

    # Missing killpg or SIGKILL falls back to proc.kill()
    proc.reset_mock()
    with patch.object(os, "killpg", None, create=True):
        worker_entry._kill_proc_group(proc)
    proc.kill.assert_called_once()

    proc.reset_mock()
    with (
        patch.object(os, "killpg", create=True),
        patch.object(signal, "SIGKILL", None, create=True),
    ):
        worker_entry._kill_proc_group(proc)
    proc.kill.assert_called_once()

    # Stream close OSError and stderr overflow
    proc_err = MagicMock()
    proc_err.pid = 77778
    proc_err.stdout.read.return_value = b""
    proc_err.stderr.read.side_effect = [b"e" * 50, b""]
    proc_err.stdout.close.side_effect = OSError("closed")
    proc_err.wait.return_value = 0
    with (
        patch("careeros.certificates.worker_entry.subprocess.Popen", return_value=proc_err),
        patch("careeros.certificates.worker_entry._kill_proc_group"),
    ):
        with pytest.raises(MemoryError):
            worker_entry._run_bounded_subprocess(["x"], timeout_seconds=5.0, max_stdout_bytes=10)


# --- Group B: worker OCR and renderer helpers ---


def test_worker_ocr_and_pdf_renderer_helpers(tmp_path: Path) -> None:
    tsv = (
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\t"
        "width\theight\tconf\ttext\n"
        "bad\n"
        "5\t1\t1\t1\t1\t1\t0\t0\t0\t0\t95\t   \n"
        "5\t1\t1\t1\t1\t2\t0\t0\t0\t0\tbad\tHello\n"
        "5\t1\t1\t1\t1\t3\t0\t0\t0\t0\t70\tWorld\n"
    )
    parsed = worker_entry._parse_tsv(tsv)
    assert parsed["text"] == "Hello World"
    assert parsed["low_confidence_words"] == 1

    img_path = tmp_path / "sample.png"
    img_path.write_bytes(_png_bytes(10, 10))

    with patch("careeros.certificates.worker_entry.shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="OCR_BINARY_MISSING"):
            worker_entry._run_tesseract(img_path, language="eng", timeout_seconds=5.0)

    with (
        patch("careeros.certificates.worker_entry.shutil.which", return_value="/usr/bin/tesseract"),
        patch("careeros.certificates.worker_entry._run_bounded_subprocess", return_value=(1, b"")),
    ):
        with pytest.raises(RuntimeError, match="OCR_EXECUTION_FAILED"):
            worker_entry._run_tesseract(img_path, language="eng", timeout_seconds=5.0)

    with (
        patch("careeros.certificates.worker_entry.shutil.which", return_value="/usr/bin/tesseract"),
        patch(
            "careeros.certificates.worker_entry._run_bounded_subprocess",
            return_value=(0, tsv.encode("utf-8")),
        ),
    ):
        res = worker_entry._run_tesseract(img_path, language="eng", timeout_seconds=5.0)
    assert res["word_count"] == 2

    pdf_path = tmp_path / "sample.pdf"
    pdf_path.write_bytes(_pdf_bytes())
    with patch("careeros.certificates.worker_entry.shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="PDF_RENDERER_MISSING"):
            worker_entry._render_pdf_page(
                pdf_path,
                page_number=1,
                out_dir=tmp_path,
                dpi=150,
                max_width=500,
                max_height=500,
                timeout_seconds=5.0,
            )

    with (
        patch("careeros.certificates.worker_entry.shutil.which", return_value="/usr/bin/pdftoppm"),
        patch("careeros.certificates.worker_entry._run_bounded_subprocess", return_value=(2, b"")),
    ):
        with pytest.raises(RuntimeError, match="PDF_RENDER_FAILED"):
            worker_entry._render_pdf_page(
                pdf_path,
                page_number=1,
                out_dir=tmp_path,
                dpi=150,
                max_width=500,
                max_height=500,
                timeout_seconds=5.0,
            )

    empty_dir = tmp_path / "empty_render"
    empty_dir.mkdir()
    with (
        patch("careeros.certificates.worker_entry.shutil.which", return_value="/usr/bin/pdftoppm"),
        patch("careeros.certificates.worker_entry._run_bounded_subprocess", return_value=(0, b"")),
    ):
        with pytest.raises(RuntimeError, match="PDF_RENDER_EMPTY"):
            worker_entry._render_pdf_page(
                pdf_path,
                page_number=1,
                out_dir=empty_dir,
                dpi=150,
                max_width=500,
                max_height=500,
                timeout_seconds=5.0,
            )

    (empty_dir / "page_1-1.png").write_bytes(_png_bytes(800, 10))
    with (
        patch("careeros.certificates.worker_entry.shutil.which", return_value="/usr/bin/pdftoppm"),
        patch("careeros.certificates.worker_entry._run_bounded_subprocess", return_value=(0, b"")),
    ):
        with pytest.raises(RuntimeError, match="RENDERED_DIMENSION_EXCEEDED"):
            worker_entry._render_pdf_page(
                pdf_path,
                page_number=1,
                out_dir=empty_dir,
                dpi=150,
                max_width=500,
                max_height=500,
                timeout_seconds=5.0,
            )
        ok_path = worker_entry._render_pdf_page(
            pdf_path,
            page_number=1,
            out_dir=empty_dir,
            dpi=150,
            max_width=1000,
            max_height=1000,
            timeout_seconds=5.0,
        )
    assert ok_path.name == "page_1-1.png"


# --- Group C: image processing ---


def test_worker_image_processing_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    in_dir = tmp_path / "img_in"
    in_dir.mkdir()
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", 50_000_000)

    # Valid JPEG + truncation, and confirm Image.MAX_IMAGE_PIXELS is restored
    (in_dir / "document.jpeg").write_bytes(_jpeg_bytes(20, 20))
    _write_req(in_dir, {"detected_format": "jpeg", "max_extracted_chars_per_document": 5})
    fake_ocr = {
        "text": "ABCDEFGHIJ",
        "mean_confidence": 0.9,
        "word_count": 1,
        "low_confidence_words": 0,
    }
    with patch.object(worker_entry, "_run_tesseract", return_value=fake_ocr):
        res_jpg = worker_entry._process_request(in_dir)
    assert res_jpg["status"] == "ok"
    assert res_jpg["truncated"] is True
    assert res_jpg["pages"][0]["raw_text"] == "ABCDE"
    assert Image.MAX_IMAGE_PIXELS == 50_000_000

    # Restrictive max_image_pixels=100 on 20x20 (400px) triggers Pillow DecompressionBombError
    _write_req(in_dir, {"detected_format": "jpeg", "max_image_pixels": 100})
    bomb_res = worker_entry._process_request(in_dir)
    assert bomb_res["code"] == "DECOMPRESSION_BOMB_REJECTED"
    assert Image.MAX_IMAGE_PIXELS == 50_000_000

    # Subsequent valid image with normal policy must NOT be contaminated
    _write_req(in_dir, {"detected_format": "jpeg", "max_image_pixels": 20_000_000})
    with patch.object(worker_entry, "_run_tesseract", return_value=fake_ocr):
        assert worker_entry._process_request(in_dir)["status"] == "ok"
    assert Image.MAX_IMAGE_PIXELS == 50_000_000

    # Explicit pixel-limit and invalid-dimension checks via mocked Image.open
    fake_img_big = MagicMock()
    fake_img_big.__enter__.return_value = fake_img_big
    fake_img_big.size = (50, 50)
    with patch.object(Image, "open", return_value=fake_img_big):
        _write_req(in_dir, {"detected_format": "jpeg", "max_image_pixels": 2000})
        assert worker_entry._process_request(in_dir)["code"] == "IMAGE_PIXEL_LIMIT_EXCEEDED"
    assert Image.MAX_IMAGE_PIXELS == 50_000_000

    fake_img_zero = MagicMock()
    fake_img_zero.__enter__.return_value = fake_img_zero
    fake_img_zero.size = (0, 10)
    with patch.object(Image, "open", return_value=fake_img_zero):
        assert worker_entry._process_request(in_dir)["code"] == "INVALID_IMAGE_DIMENSIONS"
    assert Image.MAX_IMAGE_PIXELS == 50_000_000

    # Malformed image restores MAX_IMAGE_PIXELS
    (in_dir / "document.png").write_bytes(b"NOT_A_PNG")
    _write_req(in_dir, {"detected_format": "png"})
    assert worker_entry._process_request(in_dir)["code"] == "MALFORMED_IMAGE"
    assert Image.MAX_IMAGE_PIXELS == 50_000_000

    # DecompressionBombError via Image.open
    (in_dir / "document.png").write_bytes(_png_bytes(10, 10))
    bomb_error = Image.DecompressionBombError("bomb")
    with patch.object(Image, "open", side_effect=bomb_error):
        res_bomb = worker_entry._process_request(in_dir)
    assert res_bomb["code"] == "DECOMPRESSION_BOMB_REJECTED"
    assert Image.MAX_IMAGE_PIXELS == 50_000_000

    # Expired deadline before OCR
    clock = iter([100.0, 150.0])
    with patch(
        "careeros.certificates.worker_entry.time.monotonic",
        side_effect=lambda: next(clock, 150.0),
    ):
        with pytest.raises(TimeoutError):
            worker_entry._process_request(in_dir)


# --- Group D: PDF processing ---


def test_worker_pdf_processing_branches(tmp_path: Path) -> None:
    in_dir = tmp_path / "pdf_in"
    in_dir.mkdir()

    # Malformed PDF
    (in_dir / "document.pdf").write_bytes(b"%PDF-1.4\nbroken")
    _write_req(in_dir, {"detected_format": "pdf"})
    assert worker_entry._process_request(in_dir)["code"] == "MALFORMED_PDF"

    # Empty 0-page PDF
    empty_writer = PdfWriter()
    ebuf = BytesIO()
    empty_writer.write(ebuf)
    (in_dir / "document.pdf").write_bytes(ebuf.getvalue())
    assert worker_entry._process_request(in_dir)["code"] == "EMPTY_PDF"

    # Multi-page PDF with budget exhaustion before page 2
    (in_dir / "document.pdf").write_bytes(_pdf_bytes(pages=2))
    _write_req(in_dir, {"detected_format": "pdf", "ocr_timeout_per_document_seconds": 5.0})
    clock_doc = iter([10.0, 10.0, 10.0, 10.0, 20.0])
    with (
        patch(
            "careeros.certificates.worker_entry.time.monotonic",
            side_effect=lambda: next(clock_doc, 20.0),
        ),
        patch.object(worker_entry, "_render_pdf_page", return_value=tmp_path / "p.png"),
        patch.object(
            worker_entry,
            "_run_tesseract",
            return_value={
                "text": "Page 1",
                "mean_confidence": 0.9,
                "word_count": 2,
                "low_confidence_words": 0,
            },
        ),
    ):
        res_inc = worker_entry._process_request(in_dir)
    assert res_inc["incomplete_pages"] is True
    assert len(res_inc["pages"]) == 1

    # OCR budget exhausted after render
    clock_ocr = iter([10.0, 10.0, 10.0, 20.0])
    with (
        patch(
            "careeros.certificates.worker_entry.time.monotonic",
            side_effect=lambda: next(clock_ocr, 20.0),
        ),
        patch.object(worker_entry, "_render_pdf_page", return_value=tmp_path / "p.png"),
    ):
        res_no_ocr = worker_entry._process_request(in_dir)
    assert res_no_ocr["incomplete_pages"] is True
    assert len(res_no_ocr["pages"]) == 0


# --- Group E: worker entrypoint protocol ---


def test_worker_main_oversized_and_sanitized_runtime_error(tmp_path: Path) -> None:
    in_dir = tmp_path / "proto"
    in_dir.mkdir()

    huge_res = {"status": "ok", "big": "x" * 1_100_000}
    buf_huge = BytesIO()
    with (
        patch("careeros.certificates.worker_entry._apply_posix_rlimits"),
        patch.object(worker_entry, "_process_request", return_value=huge_res),
    ):
        assert worker_entry.main(input_dir=in_dir, stdout_stream=buf_huge) == 2
    assert json.loads(buf_huge.getvalue().decode("utf-8"))["code"] == "OUTPUT_SIZE_EXCEEDED"

    buf_err = BytesIO()
    with (
        patch("careeros.certificates.worker_entry._apply_posix_rlimits"),
        patch.object(
            worker_entry,
            "_process_request",
            side_effect=RuntimeError("SECRET_CANARY_UPPERCASE"),
        ),
    ):
        assert worker_entry.main(input_dir=in_dir, stdout_stream=buf_err) == 5
    parsed_err = json.loads(buf_err.getvalue().decode("utf-8"))
    assert parsed_err["code"] == "WORKER_RUNTIME_ERROR"
    assert "SECRET_CANARY_UPPERCASE" not in buf_err.getvalue().decode("utf-8")
